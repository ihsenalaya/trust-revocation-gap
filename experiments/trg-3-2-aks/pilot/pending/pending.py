"""Reproduce the exact C05 source context before adding a bounded read-only scheduling hint."""
from pathlib import Path
import argparse
import hashlib
import sys

HERE = Path(__file__).resolve().parent
BASE = "adec3e1534f00636715172df6709955a299bff639fb94128d587b3721c0acf97"
PINS = {
    "main.go": "8d1f666a641d0214e98d78bb6327e7b3581860819f6360d94fed8f68c42c0c88",
    "agent32.go": "9a4eb455a8d7a1763bb33cacf48162f1417538247d94b0bd40a32bcb34f7f02e",
    "api.go": "77ee1d0b95f237658ca9ca7fedc5b7a4323f747738813cbe3ba0f01ba93566e8",
    "policy.go": "ab1c0d24ad5f36f93da0461ca53ec065b53bdd2fe1cc2f35316a44fb931d339e",
    "guard.c": "aeb0e458e3d495154c32e39151e353fddd15973baf238c70ab5f6b3035937dad",
}
EXTRA = ("pilot32pending.go", "pilot32pending_test.go")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok):
    if not ok:
        raise ValueError("unexpected pending overlay input")


def once(src, before, after):
    require(src.count(before) == 1)
    return src.replace(before, after)


def build(aks, dest):
    sys.path[:0] = [str(HERE.parent / "direct"), str(HERE.parents[1] / "images")]
    import progfix
    from context import sums, NEW_PATH

    progfix.build(aks.resolve(), dest)
    files = {f.relative_to(dest).as_posix(): f.read_bytes() for f in dest.rglob("*") if f.is_file()}
    require(sha(sums(files)) == BASE)
    root = NEW_PATH + "pilot/pending/"
    for name in ("pending.py", *EXTRA):
        src = HERE / name
        require(src.is_file() and not src.is_symlink())
        files[root + name] = src.read_bytes().replace(b"\r\n", b"\n")
    files["compile.sh"] = once(
        files["compile.sh"], b'  "$CLANG" --version',
        b'  python3 -I -B "$lab/pilot/pending/pending.py" stage\n'
        b'  gofmt -w main.go pilot32pending*.go\n  "$CLANG" --version')
    files["SHA256SUMS"] = sums({k:v for k,v in files.items() if k not in ("Dockerfile","SHA256SUMS")})
    (dest / root).mkdir()
    for name in ("pending.py", *EXTRA):
        with (dest / root / name).open("xb") as out:
            out.write(files[root + name])
    for key in ("compile.sh", "SHA256SUMS"):
        (dest / key).write_bytes(files[key])
    print("agent-pending", sha(sums(files)))


def stage():
    for key, digest in PINS.items():
        path = Path(key)
        require(not path.is_symlink() and sha(path.read_bytes()) == digest)
    main = Path("main.go")
    src = main.read_text("utf8")
    src = once(src, "type service struct {", "type service struct {\n\tpending32 pendingHint32")
    src = once(src, "pods, e := s.api.list(ctx)",
               "pods, e := s.api.list(ctx)\n\ts.pending32 = pendingHint32{single: e == nil && len(pods) == 1}")
    anchor = 'e = s.apply(q, old, next, "denied")'
    src = once(src, anchor, anchor + '\n\t\ts.pending32.afterDeny(old, next, answer, e)')
    src = once(src, 'tick := time.NewTicker(time.Second)',
               'due32 := time.Now().Add(time.Second)\n\ttick := time.NewTicker(time.Second)')
    block = '''\t\tselect {
\t\tcase <-ctx.Done():
\t\t\treturn nil
\t\tcase <-tick.C:
\t\t}'''
    src = once(src, block, '''\t\tif e = s.pending32.recheck(ctx, due32, bootTime, s.cycle); e != nil {
\t\t\treturn e
\t\t}
''' + block.replace("case <-tick.C:", "case t := <-tick.C:\n\t\t\tdue32 = t.Add(time.Second)"))
    for name in EXTRA:
        with Path(name).open("xb") as out:
            out.write((HERE / name).read_bytes())
    main.write_bytes(src.encode())


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="command", required=True)
    b = modes.add_parser("build")
    b.add_argument("--aks-root", type=Path, required=True)
    b.add_argument("--dest", type=Path, required=True)
    modes.add_parser("stage")
    args = cli.parse_args()
    if args.command == "build":
        build(args.aks_root, args.dest)
    else:
        stage()
