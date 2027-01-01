"""Sondes bénignes exécutées dans les Pods du banc. Bibliothèque standard seule.

  listen PORT...              serveurs TCP d'isolation (avant tout chargement historique)
  matrix JSON                 ouvertures TCP sans aucun octet applicatif
  watch JSON                  sondes HTTPS/HTTP à 250 ms, connexions neuves et persistantes

Les temps sont des CLOCK_MONOTONIC du noyau du nœud (comparables au contrôleur,
à l'agent et au générateur placés sur le même nœud) doublés de l'UTC.
"""
import json
import socket
import ssl
import sys
import threading
import time

STEP = 250_000_000
LOCK = threading.Lock()


class Eof(ConnectionResetError):
    """Fermeture propre par le serveur (FIN), distinguée d'un RST."""


def emit(**row):
    with LOCK:
        sys.stdout.write(json.dumps(row, sort_keys=True) + "\n")
        sys.stdout.flush()


def cause(e):
    if isinstance(e, TimeoutError):
        return "timeout"
    if isinstance(e, ssl.SSLError):
        return "tls"
    if isinstance(e, ConnectionRefusedError):
        return "refused"
    if isinstance(e, Eof):
        return "eof"
    if isinstance(e, ConnectionResetError):
        return "reset"
    if isinstance(e, OSError):
        return "io:%s" % e.errno
    return type(e).__name__


def listen(ports):
    def serve(s):
        while True:
            c, _ = s.accept()
            c.close()
    socks = []
    for port in ports:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(64)
        socks.append(s)
        threading.Thread(target=serve, args=(s,), daemon=True).start()
    emit(listening=ports)
    threading.Event().wait()


def matrix(cfg):
    for cycle in range(cfg["cycles"]):
        for name, host, port in cfg["targets"]:
            t = time.monotonic_ns()
            try:
                socket.create_connection((host, port), timeout=2).close()
                result = "connected"
            except OSError as e:
                result = cause(e)
            emit(role=cfg["role"], cycle=cycle, target=name, result=result,
                 ms=(time.monotonic_ns() - t) // 1_000_000)


class Path:
    def __init__(self, p, run):
        self.p, self.run = p, run
        self.ctx = None
        if p.get("ca"):
            self.ctx = ssl.create_default_context(cadata=p["ca"])
        self.seq = 0
        self.buf, self.owed = b"", 0

    def connect(self, timeout):
        s = socket.create_connection((self.p["ip"], self.p["port"]), timeout=timeout)
        if self.ctx:
            s = self.ctx.wrap_socket(s, server_hostname=self.p["sni"])
        return s

    def request(self, s, keep):
        req = ["GET %s HTTP/1.1" % self.p["uri"], "Host: " + self.p["host"],
               "X-Trg31-Run: " + self.run, "X-Trg31-Id: W001",
               "Connection: " + ("keep-alive" if keep else "close"), "", ""]
        s.sendall("\r\n".join(req).encode())
        if not keep:
            self = Path(self.p, self.run)  # connexion neuve : aucun reste partagé entre fils
        # Une réponse arrivée après l'échéance appartient à la requête précédente. Elle est lue
        # et écartée : seule la réponse à la requête courante peut compter comme un succès.
        self.owed += 1
        while self.owed:
            status = self.response(s)
            self.owed -= 1
        return status

    def response(self, s):
        """Lit une réponse complète. Un reste partiel est conservé si l'échéance tombe avant la fin."""
        while True:
            head, sep, body = self.buf.partition(b"\r\n\r\n")
            if sep:
                lines = head.decode("latin1").split("\r\n")
                headers = dict(x.lower().split(": ", 1) for x in lines[1:] if ": " in x)
                if headers.get("transfer-encoding") == "chunked":
                    end = 0 if body.startswith(b"0\r\n\r\n") else body.find(b"\r\n0\r\n\r\n") + 2
                    size = end + 5 if end != 1 else None
                else:
                    size = int(headers.get("content-length", "0"))
                if size is not None and len(body) >= size:
                    self.buf = body[size:]
                    return int(lines[0].split()[1])
            chunk = s.recv(4096)
            if not chunk:
                raise Eof()
            self.buf += chunk

    def row(self, seq, lo, utc, ok, status=None, error=None, port=None):
        emit(path=self.p["name"], mode=self.p["mode"], seq=seq, lo=lo, utc=utc,
             hi=time.monotonic_ns(), ok=ok, status=status, error=error, source_port=port)

    def attempt_new(self, seq):
        lo, utc = time.monotonic_ns(), time.time_ns()
        try:
            s = self.connect(0.6)
            try:
                port = s.getsockname()[1]
                status = self.request(s, False)
            finally:
                s.close()
            self.row(seq, lo, utc, True, status, port=port)
        except Exception as e:
            self.row(seq, lo, utc, False, error=cause(e))

    def persistent(self, until):
        """Une seule socket, jamais recréée après un premier succès."""
        s, dead, nxt = None, None, time.monotonic_ns()
        while time.monotonic_ns() < until:
            self.seq += 1
            lo, utc = time.monotonic_ns(), time.time_ns()
            try:
                if dead:
                    self.row(self.seq, lo, utc, False, error="closed:" + dead)
                else:
                    if s is None:
                        s = self.connect(1.0)
                    s.settimeout(0.4)
                    status = self.request(s, True)
                    self.row(self.seq, lo, utc, True, status, port=s.getsockname()[1])
            except Exception as e:
                why = cause(e)
                self.row(self.seq, lo, utc, False, error=why)
                if s is None:
                    pass
                elif why != "timeout":
                    dead = why
            nxt = max(nxt + STEP, time.monotonic_ns())
            time.sleep(max(0, nxt - time.monotonic_ns()) / 1e9)

    def new(self, until):
        nxt = time.monotonic_ns()
        while time.monotonic_ns() < until:
            self.seq += 1
            threading.Thread(target=self.attempt_new, args=(self.seq,), daemon=True).start()
            nxt += STEP
            time.sleep(max(0, nxt - time.monotonic_ns()) / 1e9)


def watch(cfg):
    until = time.monotonic_ns() + int(cfg["seconds"] * 1e9)
    paths = [Path(p, cfg["run"]) for p in cfg["paths"]]
    emit(watch="start", lo=time.monotonic_ns(), utc=time.time_ns())
    threads = [threading.Thread(target=getattr(q, q.p["mode"]), args=(until,)) for q in paths]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    time.sleep(1.5)
    emit(watch="end", lo=time.monotonic_ns(), utc=time.time_ns())


if __name__ == "__main__":
    mode, args = sys.argv[1], sys.argv[2:]
    if mode == "listen":
        listen([int(a) for a in args])
    elif mode == "matrix":
        matrix(json.loads(args[0]))
    else:
        watch(json.loads(args[0]))
