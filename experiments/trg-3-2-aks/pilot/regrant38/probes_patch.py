"""Project only the sample counts of revoke33 onto a disposable build copy."""
from pathlib import Path
import hashlib
import sys

PIN = "777bf12e241ae65506c29fe28570610f678c5f4793a10b87ccce547bad64fef0"
PARENT = Path(__file__).resolve().parent.parent / "revoke33" / "probes.py"


def apply(path):
    if path.is_symlink() or path.samefile(PARENT):
        raise ValueError("use a disposable copy")
    source = path.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(source).hexdigest() != PIN:
        raise ValueError("wrong probe version")
    updated = source.replace(b"20_000_000, 350", b"20_000_000, 500").replace(
        b"COUNT, TAIL = 28,", b"COUNT, TAIL = 40,")
    if updated.count(b"20_000_000, 500") != 1 or updated.count(b"COUNT, TAIL = 40,") != 1:
        raise ValueError("probe projection")
    compile(updated, str(path), "exec")
    path.write_bytes(updated)
    return hashlib.sha256(updated).hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: probes_patch.py /disposable/path/probes.py")
    print(apply(Path(sys.argv[1])))
