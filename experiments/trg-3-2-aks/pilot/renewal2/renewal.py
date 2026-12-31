"""Assemble an additive, digest-checked read-failure overlay on the Pending image."""
import argparse
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
BASE = "4c96b862bf3088382170c8d32d466aff31db04d2e29cf5dfaa9d0531e491cd07"
PINS = {
    "main.go": "b3e359b8092f9f838706c5159ba787d1a7e6e698771fcaf252ff30f24032493d",
    "agent32.go": "9a4eb455a8d7a1763bb33cacf48162f1417538247d94b0bd40a32bcb34f7f02e",
    "api.go": "77ee1d0b95f237658ca9ca7fedc5b7a4323f747738813cbe3ba0f01ba93566e8",
    "pilot32pending.go": "9d23e1769aac650a499ad42ba83049928d96313276cf493e1d743de6ca4d33f8",
    "policy.go": "ab1c0d24ad5f36f93da0461ca53ec065b53bdd2fe1cc2f35316a44fb931d339e",
    "guard.c": "aeb0e458e3d495154c32e39151e353fddd15973baf238c70ab5f6b3035937dad",
}
EXTRA = ("pilot32renew.go", "pilot32renew_test.go")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok):
    if not ok:
        raise ValueError("unexpected renewal overlay input")


def once(src, before, after):
    require(src.count(before) == 1)
    return src.replace(before, after)


def build(aks, dest):
    sys.path.insert(0, str(HERE.parent / "pending"))
    import pending
    pending.build(aks.resolve(), dest)
    from context import sums, NEW_PATH

    files = {f.relative_to(dest).as_posix(): f.read_bytes() for f in dest.rglob("*") if f.is_file()}
    require(sha(sums(files)) == BASE)
    root = NEW_PATH + "pilot/renewal2/"
    (dest / root).mkdir()
    for name in ("renewal.py", *EXTRA):
        src = HERE / name
        require(src.is_file() and not src.is_symlink())
        files[root + name] = src.read_bytes().replace(b"\r\n", b"\n")
        with (dest / root / name).open("xb") as out:
            out.write(files[root + name])
    files["compile.sh"] = once(
        files["compile.sh"], b'  "$CLANG" --version',
        b'  python3 -I -B "$lab/pilot/renewal2/renewal.py" stage\n'
        b'  gofmt -w main.go api.go agent32.go pilot32renew*.go\n  "$CLANG" --version')
    files["SHA256SUMS"] = sums({k:v for k,v in files.items() if k not in ("Dockerfile","SHA256SUMS")})
    for key in ("compile.sh", "SHA256SUMS"):
        (dest / key).write_bytes(files[key])
    print("agent-renewal", sha(sums(files)))


def stage():
    for key, digest in PINS.items():
        path = Path(key)
        require(not path.is_symlink() and sha(path.read_bytes()) == digest)

    main = Path("main.go").read_text("utf8")
    main = once(main, "pending32 pendingHint32", """pending32 pendingHint32
    reading32 *readTrace32
    guard32   retryGate32""")
    main = once(main, 's.metrics.record(l, counters, reason)',
                's.reading32.attach(event, reason)\n\ts.metrics.record(l, counters, reason)')
    main = once(main, 's.pending32 = pendingHint32{single:', 's.guard32 = retryGate32{}\n\ts.pending32 = pendingHint32{single:')
    main = once(main, 's.pending32.recheck(ctx, due32, bootTime, s.cycle)',
                's.guard32.recheck(s.pending32, ctx, due32, bootTime, s.cycle)')
    main = once(main, '''ata, answer, e = s.decision32(ctx)
		if e != nil {
			return block("decision_unavailable")
		}
		cutoff, e = s.remember(answer, sample())
		if e != nil {
			return block("decision_unavailable")
		}''', '''trace := startTrace32(ctx, old)
        s.reading32 = trace
        defer func(){s.reading32=nil}()
        ata, answer, e = s.decision32(context.WithValue(ctx, traceKey32{}, trace))
        trace.End = mono()
        if e != nil {
            // Complete the original close, map and link readback, durable
            // signature and publication before considering any extra read.
            err := block("decision_unavailable")
            s.guard32 = trace.afterClose(&s.pending32, old, s.seq, err)
            return err
        }
        trace.Stage = "floor"
        cutoff, e = s.remember(answer, sample())
        if e != nil {
            return block("decision_unavailable")
        }
        trace.Stage = "verified"''')
    main = once(main, 'next.Deadline = min(next.Deadline, cutoff)',
                '''next.Deadline = min(next.Deadline, cutoff)
        if !s.reading32.grantOK(old, next, answer, bootTime()) {
            return block("decision_rejected")
        }''')
    # Preserve the exact acceptance predicates. Classify API transport
    # errors distinctly from invalid input, token, identity and crypto errors.
    api = Path("api.go").read_text("utf8")
    api = once(api, 'res, e := a.client.Do(req)\n\tif e != nil {',
               'res, e := a.client.Do(req)\n\tif e != nil {\n\t\treadError32(ctx, "transport", true)')
    api = once(api, 'if res.StatusCode != 200 {',
               '''if res.StatusCode != 200 {
            retry := res.StatusCode==408 || res.StatusCode==409 || res.StatusCode==410 || res.StatusCode==429 || (res.StatusCode>=500 && res.StatusCode<600)
            readError32(ctx,"http",retry)''')
    api = once(api, 'if e != nil || len(body) > limit || json.Unmarshal(body, out) != nil {',
               '''if e != nil || len(body) > limit || json.Unmarshal(body, out) != nil {
            if e!=nil {readError32(ctx,"body",true)}''')
    for slot, args in (
        ("ata", 'base+c.Assessment, &ata'),
        ("decision", 'a.base()+"configmaps/trg31-decision", &m'),
        ("anchor", 'a.base()+"configmaps/trg31-anchor", &anchor'),
        ("repeat", 'a.base()+"configmaps/"+obj.Metadata.Name, &fresh'),
    ):
        label = '"'+slot+'"' if slot != "repeat" else 'repeatName32(obj.Metadata.Name)'
        api = once(api, 'a.get(ctx, '+args+')', 'a.read32(ctx, '+label+', '+args+')')
    api = once(api, '|| !fenced(c, ata, m, anchor) {',
               '''|| !fenced(c, ata, m, anchor) {
            if e==nil { trace32(ctx).mixed(c, m, anchor) }''')
    api = once(api, '|| !unchanged(c, obj, fresh) {',
               '''|| !unchanged(c, obj, fresh) {
                if e==nil {trace32(ctx).changed(c, obj, fresh)}''')

    agent = Path("agent32.go").read_text("utf8")
    agent = once(agent, 'a.get(ctx, "/api/v1/namespaces/"+c.JournalNamespace',
                 'a.read32(ctx, journalName32(ctx), "/api/v1/namespaces/"+c.JournalNamespace')
    agent = once(agent, 'if s.notice(first, time.Now()) != nil {',
                 'if s.notice(first, time.Now()) != nil {\n\t\ttrace32(ctx).stage("first_auth")')
    agent = once(agent, 'if rec.State == "TRUSTED" {',
                 '''s.reading32.seen(rec, doc.Data["record"], now)
    if rec.State == "TRUSTED" {''')
    agent = once(agent, 'verifyJournal(c, first, fresh, r, time.Now()) != nil {',
                 '''verifyJournal(c, first, fresh, r, time.Now()) != nil {
            if e==nil {trace32(ctx).bracket(first, fresh, r, ctx.Err())}''')
    for name in EXTRA:
        with Path(name).open("xb") as out:
            out.write((HERE / name).read_bytes())
    for name, body in (("agent32.go", agent), ("api.go", api), ("main.go", main)):
        Path(name).write_bytes(body.encode())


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
