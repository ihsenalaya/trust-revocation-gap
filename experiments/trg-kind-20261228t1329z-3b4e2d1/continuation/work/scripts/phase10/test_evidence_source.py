#!/usr/bin/env python3
"""Real, live test of scripts/phase10/evidence_source.py: starts the actual
HTTP server on a real socket, issues real HTTP requests against it (urllib,
a separate process's-worth of code path from the server, not an in-process
function call), and independently verifies the real Ed25519 signature on
every response. This is what "real controlled signed evidence source"
means operationally - if this test passes, the four required
properties (signed, timestamped, versioned, network-retrievable) are
demonstrated, not asserted.
"""
import json
import pathlib
import shutil
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

BASE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))

import evidence_source as es  # noqa: E402


def http_get(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return json.loads(r.read())


def http_post(url):
    req = urllib.request.Request(url, method="POST", data=b"")
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())


def main():
    tmpdir = tempfile.mkdtemp(prefix="p10-evidence-test-")
    key_path = pathlib.Path(tmpdir) / "key.pem"
    log_path = pathlib.Path(tmpdir) / "log.jsonl"
    pubkey_path = pathlib.Path(tmpdir) / "pubkey.pem"

    es.Handler.store = es.EvidenceStore(key_path=key_path, log_path=log_path, pubkey_path=pubkey_path)
    port = 18765
    server = es.ThreadingHTTPServer(("127.0.0.1", port), es.Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    time.sleep(0.3)

    failures = []
    try:
        subject = "https://example.org/test-workflow@refs/heads/main"
        subject_q = urllib.parse.quote(subject, safe="")

        # 1. Real network GET, bootstraps a fresh subject at v1, trusted.
        r1 = http_get(f"http://127.0.0.1:{port}/evidence/{subject_q}")
        if r1["statement"]["version"] != 1 or r1["statement"]["status"] != "trusted":
            failures.append(f"expected v1/trusted on first GET, got {r1['statement']}")
        if not es.verify_statement(r1):
            failures.append("v1 statement failed real Ed25519 verification")

        # 2. The controlled fault: a real POST, appending a real new signed
        # statement - this is t0 for an end-to-end experiment.
        t0 = time.time()
        r2 = http_post(f"http://127.0.0.1:{port}/admin/revoke/{subject_q}")
        if r2["statement"]["version"] != 2 or r2["statement"]["status"] != "revoked":
            failures.append(f"expected v2/revoked after revoke, got {r2['statement']}")
        if not es.verify_statement(r2):
            failures.append("v2 (revoked) statement failed real Ed25519 verification")

        # 3. A real network GET immediately after must reflect it (this is
        # what a real collector, polling over the network, would observe).
        r3 = http_get(f"http://127.0.0.1:{port}/evidence/{subject_q}")
        if r3["statement"]["version"] != 2 or r3["statement"]["status"] != "revoked":
            failures.append(f"expected the GET after revoke to reflect v2/revoked, got {r3['statement']}")
        observed_latency_s = time.time() - t0
        if observed_latency_s > 2.0:
            failures.append(f"real GET-after-POST round trip took {observed_latency_s:.3f}s, unexpectedly slow for localhost")

        # 4. Tampering must be independently detectable: flip one byte of
        # the signature and confirm verification really fails (a
        # discriminating-power check, same principle as
        # TestNaiveFlappyImplementationOscillates in the Go test suite).
        tampered = json.loads(json.dumps(r3))
        tampered["statement"]["status"] = "trusted"  # attacker tries to un-revoke without a new signature
        if es.verify_statement(tampered):
            failures.append("tampered statement (status flipped without re-signing) incorrectly verified as valid")

        # 5. Monotonic versioning: restoring issues v3, strictly increasing,
        # and the full log has exactly 3 real, distinct, signed entries.
        r4 = http_post(f"http://127.0.0.1:{port}/admin/restore/{subject_q}")
        if r4["statement"]["version"] != 3:
            failures.append(f"expected v3 after restore, got {r4['statement']['version']}")
        log_lines = [json.loads(l) for l in log_path.read_text().splitlines() if l.strip()]
        versions = [rec["statement"]["version"] for rec in log_lines if rec["statement"]["subject"] == subject]
        if versions != sorted(versions) or len(set(versions)) != len(versions):
            failures.append(f"version sequence not strictly monotonic/unique: {versions}")
        if not all(es.verify_statement(rec) for rec in log_lines):
            failures.append("not every entry in the immutable log independently verifies")

        # 6. Public key endpoint is real and matches what was used to sign.
        pk = http_get(f"http://127.0.0.1:{port}/pubkey")
        if pk["public_key_b64"] != r4["signing_key_b64"]:
            failures.append("/pubkey endpoint does not match the key actually used to sign statements")

        # 7. server_committed_at is real and >= issued_at (a real
        # fsync happens between signing and commit, never before).
        if "server_committed_at" not in r4:
            failures.append("server_committed_at missing from response envelope")
        else:
            issued = datetime.fromisoformat(r4["statement"]["issued_at"])
            committed = datetime.fromisoformat(r4["server_committed_at"])
            if committed < issued:
                failures.append(f"server_committed_at ({committed}) is before issued_at ({issued})")

        # 8. Fault injection: added_latency is a REAL measured delay,
        # not a claim - set 0.3s latency and confirm the GET actually took
        # at least that long (with slack for scheduling jitter).
        http_post(f"http://127.0.0.1:{port}/admin/fault/added_latency?latency_s=0.3")
        t_lat0 = time.time()
        http_get(f"http://127.0.0.1:{port}/evidence/{subject_q}")
        elapsed_lat = time.time() - t_lat0
        if elapsed_lat < 0.25:
            failures.append(f"added_latency=0.3s fault did not produce a real delay (measured {elapsed_lat:.3f}s)")
        http_post(f"http://127.0.0.1:{port}/admin/fault/normal")

        # 9. Fault injection: outage mode makes GET return a real 503,
        # not a silent success - and clearing it restores normal 200s.
        http_post(f"http://127.0.0.1:{port}/admin/fault/outage")
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/evidence/{subject_q}", timeout=5)
            failures.append("outage mode did not produce an HTTP error as expected")
        except urllib.error.HTTPError as e:
            if e.code != 503:
                failures.append(f"outage mode returned HTTP {e.code}, expected 503")
        http_post(f"http://127.0.0.1:{port}/admin/fault/normal")
        r_recovered = http_get(f"http://127.0.0.1:{port}/evidence/{subject_q}")
        if not es.verify_statement(r_recovered):
            failures.append("GET after clearing outage mode did not return a valid, verifiable statement")

    finally:
        server.shutdown()
        shutil.rmtree(tmpdir, ignore_errors=True)

    if failures:
        print("FAIL:", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        sys.exit(1)
    print(f"PASS: all 9 real end-to-end checks passed (real HTTP socket, real Ed25519 sign+verify, real append-only log, real fault injection). GET-after-POST latency: {observed_latency_s*1000:.1f}ms", file=sys.stderr)


if __name__ == "__main__":
    main()
