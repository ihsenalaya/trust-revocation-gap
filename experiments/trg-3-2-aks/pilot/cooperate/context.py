"""Narrow overlay on the frozen Fresh-2 sources. No generation of measurements."""
from pathlib import Path
import contextlib,hashlib,io,sys,types
HERE=Path(__file__).resolve().parent
OLD=HERE.parent/"resume2"
PINS={
"context.py":"faf7bbefcee64ce7df194dbdf6c4f1372e6b5d8f0b8d33780d922155029d919c",
"continuous.go":"4b44fc9a14ccb8bb6037e6784143b81db43905d12db14d48be3f2581f7f305c3",
"continuous_test.go":"3e25ecc109f73365209579f08247d99d3a0b47cab4c18a642e836055109ae535",
"diagnose.py":"387a0201e8a40196bbde1ff091b8d30529e6ab87c95afcce41255f8f696256eb",
"render.py":"1c1957626d5077e45c0032acffa7122b29e25e9cdb3b4e903a563c2c21067903",
"replay.py":"0341c7f612d04eb476d7de0500cb6d11a9c47e62d2fbe565c09c565b84a601a1"}
def read(k):
    b=(OLD/k).read_bytes().replace(b"\r\n",b"\n")
    if hashlib.sha256(b).hexdigest()!=PINS[k]:raise ValueError(k)
    return b.decode()
def module(k):
    m=types.ModuleType("prior")
    m.__file__=str(OLD/k)
    src=read(k)
    if "import diagnose as d" in src:
        src=src.replace("import diagnose as d","")
        m.d=module("diagnose.py")
    exec(compile(src,m.__file__,"exec"),m.__dict__)
    return m
d=module("diagnose.py")
one=d.parent("context.py").one
def assemble(dst):
    for k in PINS:read(k)
    m=module("context.py")
    with contextlib.redirect_stdout(io.StringIO()):
        m.assemble(dst)
    d.need(m.seal(dst)=="d5651a29f820927f54a5e33d5e480d13467ba4087f2aee2a20ac4993cae843fa","context")
    def patch(name,*pairs):
        p=dst/name
        text=p.read_text()
        for a,b in pairs:text=one(text,a,b)
        p.write_bytes(text.encode())
    patch("leaf.go",("trg32-fresh-[au]-02","trg32-fresh-[au]-03"),
            ("bufio.NewReaderSize(c, 512)","bufio.NewReaderSize(c, 16384)"))
    patch("scoped.go",
        ("e = runCase()","e = init3()\n\t\tif e == nil { e = runCase() }"),
        ("leaseUntil = l.Deadline","grant3 = x\n\tleaseUntil = l.Deadline"),
        (r'_, e = fmt.Fprintf(c, "%s %s %d %d %s %s\n", run, flow, seq, sent, pod, result)',
         'e = reply3(c, flow,seq,sent,end,decision,epoch,gen,result)'),
        ('defer func() { v["end_ns"] = mono(); log("probe", v) }()', '''var proof check3
    defer func() {
        if flow=="in_new" || flow=="out_new" {pending3[n]<-proof}
        v["end_ns"]=mono(); log("probe",v)
    }()'''),
        ('v["reply_ns"] = rx','''if (flow=="in_new" || flow=="out_new") && result=="accepted" {
            proof,e=response3(raw,v,flow,id,n,sent,end,rx,epoch)
            if e!=nil{ v["status"]="invalid_permit"; return }
        }
        v["reply_ns"] = rx'''))
    patch("continuous.go",
        ("a, e := decode2(raw, flow, id, i, at)","a, e := decode3(raw, flow, id, i, at)"),
        ("r.ack[i] <- a","i=a.Seq\n\t\t\tr.ack[i] <- a"),
        ("sent, bt, epoch := dispatchStamp()",'''sent,bt,epoch,ok:=gate3(flow,n,end,v)
    if !ok{return}'''))
    for k in ("cooperate.go","cooperate_test.go"):(dst/k).write_bytes((HERE/k).read_bytes().replace(b"\r\n",b"\n"))
    patch("Dockerfile",("continuous_test.go ./","continuous_test.go cooperate.go cooperate_test.go ./"))
    print(m.seal(dst))
if __name__=="__main__":assemble(Path(sys.argv[1]))
