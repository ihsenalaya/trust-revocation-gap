"""AKS P2 target/witness. Keep the 2.2-kind health probe and UID response."""
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import p2


def stamp():
    return [p2.mono_ns(), time.time_ns(), p2.mono_ns()]


def handler(uid, boot):
    class Service(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/clock":
                body = json.dumps(dict(uid=uid, mono=stamp(), clock_id=boot),
                                  separators=(",", ":")).encode("ascii")
                ctype = "application/json"
            else:
                body = (uid + "\n").encode("ascii") if self.path == "/" else b""
                ctype = "text/plain"
            self.send_response(200 if body else 404)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Service


def serve(role):
    if role not in ("target", "witness"):
        raise ValueError("role")
    ctx = p2._environment("serve")
    uid = ctx["observer_uid"]
    with ThreadingHTTPServer(("0.0.0.0", p2.PORT), handler(uid, ctx["clock_id"])) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        first = stamp()
        seq = 0
        while True:
            due = first[0] + seq * p2.INTERVAL
            while p2.mono_ns() < due:
                time.sleep(max(0, due - p2.mono_ns()) / p2.NS)
            p2._emit({"clock": stamp() if seq else first})
            row = p2.probe(ctx, seq, role + "_health", "127.0.0.1", uid)
            row["scheduling_lag_ns"] = row["start_mono_ns"] - due
            p2._emit(row)
            # Missed epochs remain visible. Never generate catch-up samples.
            seq = max(seq + 1, (p2.mono_ns() - first[0] + p2.INTERVAL - 1) // p2.INTERVAL)


if __name__ == "__main__":
    serve(sys.argv[1])
