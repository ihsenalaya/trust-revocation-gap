"""Passive access log for the unmodified TRG phase10 signed source.

Use on loopback or inside a dedicated, isolated pod. One fresh source per arm.
No controller, cluster connection or clock reconciliation is implemented here.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import sys
import threading
import time
import urllib.parse
import uuid
from datetime import datetime, timezone

if __package__:
    from .p5_accounting import request_id
else:
    from p5_accounting import request_id

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "work/scripts/phase10/evidence_source.py"
SCOPE = ("synthetic", "pilots", "raw")


def load_source():
    if SCRIPT.resolve() != SCRIPT:
        raise ValueError("linked source path")
    spec = importlib.util.spec_from_file_location("trg_signed_source", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    old = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = old
    return module


source = load_source()


class VolatileKey:
    """Original Ed25519 key generation, no persistence across source restarts."""

    @staticmethod
    def exists():
        return False

    @staticmethod
    def write_bytes(data):
        return len(data)


def stamp():
    t = time.time_ns()
    return dict(utc=datetime.fromtimestamp(t // 10**9, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S") + f".{t % 10**9:09d}Z", utc_ns=t,
        mono_ns=time.monotonic_ns())


def checked_id(value):
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,95}", value):
        raise ValueError("unsafe identifier")
    return value


class Journal:
    def __init__(self, path, campaign, attempt, scope, target):
        self.file = path.open("x", encoding="utf-8", newline="\n")
        self.base = dict(campaign=campaign, attempt=attempt, scope=scope, target=target,
                         host=socket.gethostname(), observer="signed_source",
                         clock_resolution_s={k: time.get_clock_info(k).resolution
                                             for k in ("time", "monotonic")})
        self.lock = threading.Lock()
        self.failed = threading.Event()
        self.count = 0
        self.records = []

    def append(self, event):
        with self.lock:
            self.count += 1
            row = dict(self.base, seq=self.count, event_id=uuid.uuid4().hex, **event)
            self.file.write(json.dumps(row, separators=(",", ":"), allow_nan=False) + "\n")
            self.file.flush()
            os.fsync(self.file.fileno())
            self.records.append(row)


class ObservedHandler(source.Handler):
    def _json(self, code, obj):
        self.event["http_code"] = code
        if self.event.get("subject") and isinstance(obj, dict) and "statement" in obj:
            self.event["record"] = obj
        return super()._json(code, obj)

    def _record(self, fn):
        start = stamp()
        path = self.path.partition("?")[0]
        self.event = dict(method=self.command, route="other", start=start,
                          http_code=None, returncode=None, error=None)
        if path == "/pubkey":
            self.event["route"] = "pubkey"
        for prefix, route in (("/evidence/", "get"), ("/admin/revoke/", "revoke"),
                              ("/admin/restore/", "restore")):
            if path.startswith(prefix):
                self.event["route"] = route
                if route == "get":
                    self.event["request_id"] = request_id(self.headers)
                subject = urllib.parse.unquote(path[len(prefix):])
                if re.fullmatch(r"[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}", subject):
                    self.event["subject"] = subject
                break
        try:
            fn()
            self.event["returncode"] = 0
        except Exception as exc:
            self.event.update(returncode=1, error=type(exc).__name__)
            raise
        finally:
            self.event["end"] = stamp()
            self.event["status"] = ("OK" if self.event["returncode"] == 0
                                    and self.event["http_code"] == 200 else "UNKNOWN")
            try:
                self.server.journal.append(self.event)
            except Exception:
                self.server.journal.failed.set()
                self.server.shutdown()
                raise

    def do_GET(self):
        return self._record(super().do_GET)

    def do_POST(self):
        return self._record(super().do_POST)


class RecordedServer(source.ThreadingHTTPServer):
    # Wait for the final observations to be durable before closing.
    daemon_threads = False

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(12)
        return sock, addr

    def handle_error(self, request, client_address):
        self.journal.failed.set()
        print("Source handler failed, invalidate arm", file=sys.stderr, flush=True)

    def server_close(self):
        super().server_close()
        if hasattr(self, "journal"):
            self.journal.file.close()


def make_server(scope, campaign, attempt, host="127.0.0.1", port=0, embedded=False,
                target="synthetic"):
    if scope not in SCOPE or host not in ("127.0.0.1", "0.0.0.0"):
        raise ValueError("bad scope or bind address")
    if scope == "synthetic" and host != "127.0.0.1":
        raise ValueError("synthetic run must stay local")
    checked_id(campaign)
    directory = (ROOT / scope / checked_id(attempt) / "source" if embedded else
                 ROOT / scope / ("p5-source-" + checked_id(attempt)))
    if directory.resolve() != directory:
        raise ValueError("linked data path")
    directory.mkdir(mode=0o700, exist_ok=False)
    store = source.EvidenceStore(key_path=VolatileKey(), log_path=directory / "evidence_log.jsonl",
                                 pubkey_path=directory / "public.raw")

    class TrialHandler(ObservedHandler):
        pass

    TrialHandler.store = store
    srv = RecordedServer((host, port), TrialHandler)
    try:
        srv.journal = Journal(directory / "access.jsonl", campaign, attempt, scope, target)
    except Exception:
        srv.server_close()
        raise
    return srv


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=SCOPE, required=True)
    parser.add_argument("--campaign", required=True)
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--host", choices=("127.0.0.1", "0.0.0.0"), default="127.0.0.1")
    args = parser.parse_args()
    with make_server(**vars(args)) as srv:
        print("Source ready", srv.server_port, flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
    if srv.journal.failed.is_set():
        raise SystemExit(1)


if __name__ == "__main__":
    main()
