"""La sonde persistante ne doit pas compter une réponse tardive comme un succès de la requête suivante.

usage: test_probe.py probe.py   (code 0 si chaque succès correspond à la requête courante)
Le serveur place le numéro de la requête dans le code de réponse (200 + numéro).
"""
import importlib.util
import io
import json
import socket
import sys
import threading
import time
from contextlib import redirect_stdout

spec = importlib.util.spec_from_file_location("probe", sys.argv[1])
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
CUT = 20  # numéro de la dernière requête servie ; ensuite le serveur se tait


def serve(listener):
    s, _ = listener.accept()
    buf, n = b"", 0
    while True:
        try:
            chunk = s.recv(4096)
        except OSError:
            return
        if not chunk:
            return
        buf += chunk
        while b"\r\n\r\n" in buf:
            _, _, buf = buf.partition(b"\r\n\r\n")
            n += 1
            if n > CUT:
                continue
            if n == 6:
                time.sleep(0.6)  # réponse retardée au-delà de l'échéance de 0,4 s
            time.sleep(0.005)  # chaque réponse part dans son propre segment, comme après une coupure réseau
            s.sendall(b"HTTP/1.1 %d OK\r\n" % (200 + n) + (
                b"content-length: 2\r\n\r\nok" if n % 2 else
                b"transfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"))


listener = socket.create_server(("127.0.0.1", 0))
threading.Thread(target=serve, args=(listener,), daemon=True).start()
path = probe.Path({"ip": "127.0.0.1", "port": listener.getsockname()[1], "host": "x", "uri": "/",
                   "name": "t", "mode": "persistent"}, "test")
out = io.StringIO()
with redirect_stdout(out):
    path.persistent(time.monotonic_ns() + 8_000_000_000)
rows = [json.loads(x) for x in out.getvalue().splitlines()]
ok = [r for r in rows if r["ok"]]
late = [r["seq"] for r in ok if r["status"] != 200 + r["seq"]]
print("succès=%d, expirations=%d, succès sans réponse à la requête courante=%s" %
      (len(ok), sum(r["error"] == "timeout" for r in rows), late))
sys.exit(1 if late or len(ok) < 15 else 0)
