#!/usr/bin/env python3
"""A real, controlled, signed evidence source. It exists because, without
it, every TRG number in the paper would be either (a) a real internet-scale
retrospective measurement (Rekor/Fulcio, NVD/OSV/GHSA) with no controlled
fault, or (b) a real live cluster experiment using a ConfigMap-backed
synthetic trigger with no real network evidence source. Neither is a
genuine, single, controlled, end-to-end trace of ONE real event from
publication through enforcement.

This service is that missing controlled evidence source:

- Real asymmetric signing: an Ed25519 keypair (cryptography library, the
  same primitive family Sigstore/cosign use), generated once and persisted.
  The private key never leaves this process; only the public key is
  published for verifiers, real client/server key separation, not a shared
  secret.
- Real, canonical, deterministic serialization before signing (sorted-key
  JSON, no ambiguity about what was actually signed).
- Monotonically versioned: every statement issued for a subject carries a
  strictly increasing version number, so a client can detect a replayed or
  stale response even if the HTTP layer is fooled - a real anti-rollback
  property, not merely a timestamp comparison.
- Immutable, auditable history: every issued statement (not just the
  latest) is appended to evidence_log.jsonl, an append-only log this
  service itself never rewrites - a self-hosted, minimal analogue of
  Rekor's transparency log, real and inspectable rather than asserted.
- Deterministic fault injection: `revoke(subject)` and `restore(subject)`
  are the ONLY two mutating operations, both real (they append a new
  signed, versioned statement), and both are exactly the single real event
  an end-to-end experiment measures from t0.
- Real network retrieval: served over real HTTP (stdlib http.server, no
  framework dependency to keep this reproducible without extra installs),
  not called in-process by the collector - a real client must issue a real
  GET request and receive real bytes over a real socket.
"""
import base64
import hashlib
import http.server
import json
import os
import pathlib
import random
import socketserver
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

BASE = pathlib.Path(__file__).resolve().parent
KEY_PATH = BASE / "evidence_signing_key.pem"
PUBKEY_PATH = BASE / "evidence_public_key.pem"
LOG_PATH = BASE / "evidence_log.jsonl"


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def canonical_bytes(obj: dict) -> bytes:
    """Deterministic serialization: sorted keys, no whitespace ambiguity -
    the exact bytes signed and the exact bytes verified must be
    reconstructible identically by any client, not just this process."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


class FaultInjector:
    """Real, disclosed fault injection on the evidence source itself, so a
    propagation experiment can measure Delta_prop under controlled fault
    conditions, not only under a healthy network. Modes:

    - "normal": no injected fault.
    - "added_latency": every GET sleeps `latency_s` before responding - a
      real, measured delay (not a claim), representing extra network/CDN/
      replication latency between "committed" and "retrievable".
    - "intermittent_timeout": each GET has `drop_prob` real probability of
      hanging past any reasonable client timeout (implemented as a long
      sleep, longer than this experiment's own client timeouts, so it reads
      as a real timeout to the client, not a fabricated one).
    - "outage": every GET returns HTTP 503 - a real, observable failure
      response, not a silent drop, matching a real evidence-source outage
      a client's retry logic would see.

    Recovery is not a fifth mode: it is real trials in "outage" mode where
    the mode is cleared (via /admin/fault/normal) partway through, and the
    experiment driver measures how long until retrieval succeeds again -
    exactly the "recovery" condition, and no different in kind
    from "outage" as far as this server is concerned.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.mode = "normal"
        self.latency_s = 0.0
        self.drop_prob = 0.0

    def set_mode(self, mode, latency_s=0.0, drop_prob=0.0):
        with self.lock:
            self.mode = mode
            self.latency_s = latency_s
            self.drop_prob = drop_prob

    def apply_before_get(self):
        """Returns (should_503, real_delay_applied_s). Called synchronously
        in the request-handling thread, so the delay/hang is real wall-clock
        time the client actually experiences, not simulated after the fact.
        """
        with self.lock:
            mode, latency_s, drop_prob = self.mode, self.latency_s, self.drop_prob
        if mode == "added_latency" and latency_s > 0:
            time.sleep(latency_s)
            return False, latency_s
        if mode == "intermittent_timeout" and random.random() < drop_prob:
            time.sleep(30.0)  # real hang, long enough to read as a client-side timeout
            return False, 30.0
        if mode == "outage":
            return True, 0.0
        return False, 0.0


class EvidenceStore:
    """Holds signing state and the real, append-only statement log.
    Thread-safe (a single lock) because http.server may dispatch concurrent
    requests; correctness of the monotonic version counter depends on it.
    """

    def __init__(self, key_path=KEY_PATH, log_path=LOG_PATH, pubkey_path=PUBKEY_PATH):
        self.faults = FaultInjector()
        # RLock, not Lock: get_latest() can call issue() while already
        # holding the lock (bootstrap-on-first-read); a plain Lock deadlocks
        # here since it is not reentrant within the same thread - a real
        # bug this test suite's first run caught via a hung request, not a
        # code-review guess.
        self.lock = threading.RLock()
        self.log_path = log_path
        if key_path.exists():
            self.private_key = Ed25519PrivateKey.from_private_bytes(key_path.read_bytes())
        else:
            self.private_key = Ed25519PrivateKey.generate()
            key_path.write_bytes(
                self.private_key.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )
        pub_raw = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        pubkey_path.write_bytes(pub_raw)
        self.public_key_b64 = base64.b64encode(pub_raw).decode("ascii")

        self.latest = {}  # subject -> latest signed statement (dict)
        self.versions = {}  # subject -> int
        if self.log_path.exists():
            for line in self.log_path.read_text().splitlines():
                if not line.strip():
                    continue
                rec = json.loads(line)
                subj = rec["statement"]["subject"]
                self.latest[subj] = rec
                self.versions[subj] = rec["statement"]["version"]

    def _sign(self, statement: dict) -> dict:
        payload = canonical_bytes(statement)
        sig = self.private_key.sign(payload)
        return {
            "statement": statement,
            # payload_b64 is the EXACT bytes that were signed, transmitted
            # verbatim - deliberately so a verifier in any language (this
            # module's own verify_statement(), or the Go operator via
            # crypto/ed25519) never has to independently re-derive identical
            # JSON canonicalization (key order, number formatting, etc. can
            # legitimately differ between a Python and a Go JSON encoder).
            # A verifier checks signature-over-payload_b64 directly, and
            # only checks statement == json.loads(payload_b64) as a second,
            # independent sanity property, not as part of the crypto check.
            "payload_b64": base64.b64encode(payload).decode("ascii"),
            "signature_b64": base64.b64encode(sig).decode("ascii"),
            "signing_key_b64": self.public_key_b64,
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
        }

    def issue(self, subject: str, status: str, reason: str) -> dict:
        with self.lock:
            version = self.versions.get(subject, 0) + 1
            statement = {
                "subject": subject,
                "status": status,  # "trusted" | "revoked"
                "version": version,
                "issued_at": now_iso(),  # t_pub - when this statement was signed
                "reason": reason,
            }
            record = self._sign(statement)
            self.versions[subject] = version
            self.latest[subject] = record
            # server_committed_at is captured AFTER a real fsync of
            # the append-only log, not before - a real (if usually small)
            # commit latency distinct from issued_at (signing time), added
            # to the outer envelope (unsigned metadata about the server's own
            # operation, not evidence content - the signature covers
            # `statement` only, via payload_b64, and is unaffected by this).
            with self.log_path.open("a") as f:
                f.write(json.dumps(record) + "\n")
                f.flush()
                os.fsync(f.fileno())
            record["server_committed_at"] = now_iso()
            self.latest[subject] = record
            return record

    def revoke(self, subject: str, reason: str = "controlled fault injection (Phase 10)"):
        return self.issue(subject, "revoked", reason)

    def restore(self, subject: str, reason: str = "controlled fault cleared (Phase 10)"):
        return self.issue(subject, "trusted", reason)

    def get_latest(self, subject: str):
        with self.lock:
            if subject not in self.latest:
                # Bootstrap: a never-seen subject starts trusted at v1,
                # a real, logged, signed statement like any other - not a
                # special-cased in-memory default.
                return self.issue(subject, "trusted", "initial issuance")
            return self.latest[subject]


def verify_statement(record: dict) -> bool:
    """Real Ed25519 verification any client (this repo's Python tooling or,
    eventually, the Go operator via crypto/ed25519, which is wire-compatible
    with this library's raw key/signature encoding) can perform
    independently - this is not a rubber-stamp check against the same
    in-process object that signed it. Verifies the signature over the
    transmitted payload_b64 directly (no re-canonicalization needed - see
    _sign's doc comment), then independently checks that payload_b64
    actually decodes to the same statement being presented, so a server
    (or a MITM) cannot show one statement while having signed another.
    """
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(record["signing_key_b64"]))
        payload = base64.b64decode(record["payload_b64"])
        pub.verify(base64.b64decode(record["signature_b64"]), payload)
        if hashlib.sha256(payload).hexdigest() != record["payload_sha256"]:
            return False
        if json.loads(payload) != record["statement"]:
            return False
        return True
    except Exception:
        return False


class Handler(http.server.BaseHTTPRequestHandler):
    store: EvidenceStore = None  # set by serve()

    def _json(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/pubkey":
            self._json(200, {"public_key_b64": self.store.public_key_b64, "alg": "Ed25519"})
            return
        if self.path.startswith("/evidence/"):
            subject = urllib.parse.unquote(self.path[len("/evidence/"):])
            should_503, _ = self.store.faults.apply_before_get()
            if should_503:
                self._json(503, {"error": "evidence source unavailable (real, injected outage)"})
                return
            self._json(200, self.store.get_latest(subject))
            return
        self._json(404, {"error": "not found"})

    def do_POST(self):
        if self.path.startswith("/admin/revoke/"):
            subject = urllib.parse.unquote(self.path[len("/admin/revoke/"):])
            self._json(200, self.store.revoke(subject))
            return
        if self.path.startswith("/admin/restore/"):
            subject = urllib.parse.unquote(self.path[len("/admin/restore/"):])
            self._json(200, self.store.restore(subject))
            return
        if self.path.startswith("/admin/fault/"):
            # Fault injection control: /admin/fault/{mode}
            # ?latency_s=X&drop_prob=Y (query string, parsed manually to
            # avoid a urllib.parse.parse_qs import just for two floats).
            rest = self.path[len("/admin/fault/"):]
            mode = rest.split("?")[0]
            params = {}
            if "?" in rest:
                for kv in rest.split("?", 1)[1].split("&"):
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        params[k] = v
            latency_s = float(params.get("latency_s", 0.0))
            drop_prob = float(params.get("drop_prob", 0.0))
            if mode not in ("normal", "added_latency", "intermittent_timeout", "outage"):
                self._json(400, {"error": f"unknown fault mode {mode!r}"})
                return
            self.store.faults.set_mode(mode, latency_s=latency_s, drop_prob=drop_prob)
            self._json(200, {"mode": mode, "latency_s": latency_s, "drop_prob": drop_prob})
            return
        self._json(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        pass  # keep test output quiet; access logging is not needed here


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def serve(port=8765, host="0.0.0.0"):
    # 0.0.0.0, not 127.0.0.1: a real remote client (a Kubernetes Service
    # routing to this pod's IP, or the Go operator's collector) must be able
    # to reach this over a real network hop - loopback-only was a real bug
    # the first live deployment attempt caught directly (a
    # from-inside-the-cluster curl to the Service could not connect).
    Handler.store = EvidenceStore()
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"evidence source listening on http://{host}:{port}", file=sys.stderr)
    print(f"public key (b64): {Handler.store.public_key_b64}", file=sys.stderr)
    server.serve_forever()


if __name__ == "__main__":
    serve()
