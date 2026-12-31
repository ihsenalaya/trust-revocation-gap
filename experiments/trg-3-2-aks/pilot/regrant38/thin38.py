"""Linux-only persistent TCP variant of the 40/500 regrant38 probe.

https://github.com/torvalds/linux/blob/v6.6/include/uapi/linux/tcp.h#L98
https://github.com/torvalds/linux/blob/v6.6/net/ipv4/tcp.c#L3310-L3315
https://github.com/torvalds/linux/blob/v6.6/net/ipv4/tcp.c#L3843-L3845
"""
import hashlib
from pathlib import Path
import sys

PIN = "ca99c7127af9e4b938b69822e1fdc85e85cc9c864b3100dc234c31a17149af22"


def project(source):
    if hashlib.sha256(source).hexdigest() != PIN:
        raise ValueError("use a disposable copy after probes_patch.py")
    src = source.decode("utf-8")
    edits = [
        ("def encode(obj):", '''def thin38(sock):
    # Linux UAPI. Both callers fail the measurement on missing confirmation.
    require(sys.platform == "linux")
    option = getattr(socket, "TCP_THIN_LINEAR_TIMEOUTS", 16)
    require(option == 16)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, option, 1)
        require(sock.getsockopt(socket.IPPROTO_TCP, option) == 1)
    except OSError as exc:
        raise ValueError("TCP_THIN_LINEAR_TIMEOUTS unavailable") from exc


def encode(obj):'''),
        ('''                connected = clock()
                reader = threading.Thread''',
         '''                connected = clock()
                thin38(sock)
                reader = threading.Thread'''),
        ("""                        connected = clock()
                    stage = 'send'""",
         """                        connected = clock()
                        if keep:
                            thin38(sock)
                    stage = 'send'"""),
    ]
    for before, after in edits:
        if src.count(before) != 1:
            raise ValueError("unexpected persistent socket path")
        src = src.replace(before, after)
    compile(src, "probes.py", "exec")
    return src.encode("utf-8")


def apply(path):
    if path.name != "probes.py" or path.is_symlink() or not path.is_file():
        raise ValueError("expected disposable probes.py")
    updated = project(path.read_bytes().replace(b"\r\n", b"\n"))
    path.write_bytes(updated)
    return hashlib.sha256(updated).hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: thin38.py /disposable/path/probes.py")
    print(apply(Path(sys.argv[1])))
