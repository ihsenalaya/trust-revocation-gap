"""Generate a fresh build tree without modifying the scoped TCP reference."""
import contextlib,hashlib,io,sys,types
from pathlib import Path
HERE=Path(__file__).resolve().parent
BASE=HERE.parent/"scoped"
PINS={
"context.py":"cf5f04d509b5be8643c4f0179284803baebbbc0721c6a2acbe0abf4a243057b2",
"scoped.go":"baffcca3b8826b7e7a783c1a02a5b77c30939cd500dbca0674da5f7da2f50f33",
"scoped_test.go":"b4efb600dcf8d528aa529398d49d235267f01cc453244b2377449f9005e9b117",
"Dockerfile":"5a93d56dddc17e09b151a47a988dafed89b959870ff9a85d8c3edb23e91d1b08",
"render.py":"cc9712b65225a2925f19406c0232ad25f3cab9fdaab663a4e58221d8dd00c375",
"run.sh":"a6c3fcb8fbc4da1cff871fbd58c13fea71137f47e4271a419bf3f83fa9433aab",
"replay.py":"b11974978e3fef23d0a70786511c67d7569633312c3594455b4d9ed6265663bc",
"cleanup.sh":"24bc349d5605a9187130b6b559234fbc7de8f3b8ed8b4c880ce8589f618b09b8"}

def pinned(name):
    raw=(BASE/name).read_bytes().replace(b"\r\n",b"\n")
    if hashlib.sha256(raw).hexdigest()!=PINS[name]:raise ValueError(name)
    return raw.decode()

def one(s,a,b):
    if s.count(a)!=1:raise ValueError(a)
    return s.replace(a,b)

def assemble(dst):
    parent=types.ModuleType("scoped_build")
    parent.__file__=str(BASE/"context.py")
    exec(compile(pinned("context.py"),parent.__file__,"exec"),parent.__dict__)
    with contextlib.redirect_stdout(io.StringIO()):
        parent.assemble(dst)
    leaf=dst/"leaf.go"
    leaf.write_bytes(one(leaf.read_text(),"trg32-link-[au]","trg32-fresh-[au]").encode())
    scoped=pinned("scoped.go")
    for a,b in [
        ("l.ActiveLo = uint64(mono())","epochLock.Lock()\n\tdefer epochLock.Unlock()\n\tl.ActiveLo = uint64(mono())"),
        ("generation.Store(r.Generation)","leaseUntil = l.Deadline\n\tgeneration.Store(r.Generation)"),
        ("var sent int64\n\t\tif _, e = fmt.Sscan(string(raw), &r, &flow, &seq, &sent, &to)",
         "var sent, end int64\n\t\tvar epoch uint64\n\t\tif _, e = fmt.Sscanln(string(raw), &r, &flow, &seq, &sent, &to, &end, &epoch)"),
        ('if role == "target" && flow == "sync" && seq == -1 && allowed.Load() {',
         'if role == "target" && flow == "sync" && seq == -1 && end == 0 && epoch == 0 && allowed.Load() {'),
        ('result := "accepted"\n\t\tif role == "target" && (!allowed.Load() || sent < accepted.Load()) {',
         'decision, bt, gen, reason := decideFrame(flow, seq, sent, end, epoch)\n\t\tresult := "accepted"\n\t\tif reason != "fresh" {'),
        ('"result": result, "generation": generation.Load()','"result": result, "generation": gen, "reason": reason, "decision_ns": decision, "decision_boot_ns": bt, "deadline_ns": end, "source_epoch": epoch'),
        ('sent := mono()\n\tv["sent_ns"] = sent','sent, bt, epoch := dispatchStamp()\n\tv["sent_ns"], v["sent_boot_ns"], v["source_epoch"], v["deadline_ns"] = sent, bt, epoch, end'),
        ('fmt.Fprintln(c.c, run, flow, n, sent, id)','fmt.Fprintln(c.c, run, flow, n, sent, id, end, epoch)'),
        ('fmt.Fprintln(c.c, run, "sync", -1, mono(), env("TARGET_UID"))','fmt.Fprintln(c.c, run, "sync", -1, mono(), env("TARGET_UID"), 0, 0)'),
    ]:scoped=one(scoped,a,b)
    (dst/"scoped.go").write_bytes(scoped.encode())
    if pinned("scoped_test.go").encode()!=(dst/"scoped_test.go").read_bytes():raise ValueError("tests")
    for name in ("admit.go","admit_test.go"):(dst/name).write_bytes((HERE/name).read_bytes().replace(b"\r\n",b"\n"))
    (dst/"Dockerfile").write_bytes(one(pinned("Dockerfile"),"scoped_test.go leaf.go","scoped_test.go leaf.go admit.go admit_test.go").encode())
    h=hashlib.sha256()
    for path in sorted(dst.rglob("*")):
        if path.is_file():
            h.update((hashlib.sha256(path.read_bytes()).hexdigest()+"  "+path.relative_to(dst).as_posix()+"\n").encode())
    print(h.hexdigest())

if __name__=="__main__":assemble(Path(sys.argv[1]))
