"""Rebuild both sealed HTTP 04 contexts changing only the 01 physical names."""
import argparse
from hashlib import sha256
from pathlib import Path

CONTROL="3dd9fb7e2957325ae6d01b8c8b6f23a89155ffc702751353303bdc34b2beaf16"
HTTP="74c0e830fbedcd01035d41f8126e97d9cb1457693f02403ba57bfd09d3066c2c"
PLAN="e90fc016e7d5d023dc1eb3239f4423328d1bdff219cf40682f1d72a16422bf9c"
NV="src/trg-3-2-aks/neuvector/"
RUNS=("nv32h-01-1","nv32h-01-2")

def sums(data):
    return "".join(f"{sha256(b).hexdigest()}  {name}\n" for name,b in sorted(data.items())).encode("ascii")

def replace(text,a,b,n=1):
    if n<=0 or text.count(a)!=n:
        raise ValueError("unrecognized base at "+repr(a[:40]))
    return text.replace(a,b)

def suffix(text,counts=(1,1)):
    for run,n in zip(RUNS,counts,strict=True):
        text=replace(text,'"'+run+'"','"'+run+'-r1"',n)
    return text

def plan():
    doc=(Path(__file__).resolve().parents[1]/"http_plan.json").read_bytes()
    if sha256(doc).hexdigest()!=PLAN:raise ValueError("parent plan")
    return suffix(doc.decode("ascii")).encode()

def build(src,kind):
    files={p.relative_to(src).as_posix():p.read_bytes() for p in src.rglob("*")
           if p.is_file() and not p.is_symlink()}
    if sha256(sums(files)).hexdigest()!={"http":HTTP,"control":CONTROL}[kind]:
        raise ValueError("wrong parent context")
    if kind=="control":
        files[NV+"http_plan.json"]=plan()
        k=NV+"adapter/overlay.py"
        files[k]=replace(files[k].decode(),PLAN,sha256(plan()).hexdigest()).encode()
        k=NV+"adapter/decision_test.go"
        files[k]=suffix(files[k].decode(),(1,2)).encode()+b'''
func TestNV32RetryRejectsParent(t *testing.T) {
    for _, run := range []string{"nv32h-01-1","nv32h-01-2"} {
        l := nvFixture(t, run+"-r1")
        must31(t,l.c.nvScope())
        l.c.store.config.JournalName=run
        if l.c.nvScope()==nil {t.Fatal("original journal")}
    }
}
'''
        files["SHA256SUMS"]=sums({k:v for k,v in files.items() if k not in ("Dockerfile","SHA256SUMS")})
    else:
        files["scoped.go"]=suffix(files["scoped.go"].decode()).encode()
        files["leaf.go"]=replace(files["leaf.go"],b"^nv32h-0[1-8]-[12]$",b"^nv32h-(01-[12]-r1|0[2-8]-[12])$")
        files["web_test.go"]+=b'''
func TestRetryNames(t *testing.T) {
    for _, id := range []string{"nv32h-01-1","nv32h-01-2","nv32h-02-2-r1","nv32h-01-2-r2"} {
        if runRE.MatchString(id) || arms[id]!="" {t.Fatal("foreign scope")}
    }
    if arms["nv32h-01-1-r1"]!="TRG32" || arms["nv32h-01-2-r1"]!="NeuVector" {t.Fatal("order")}
}
'''
    return files

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("kind",choices=("http","control"))
    p.add_argument("parent",type=Path)
    p.add_argument("--out",type=Path)
    a=p.parse_args()
    files=build(a.parent,a.kind)
    if a.out:
        a.out.mkdir(mode=0o700,exist_ok=False)
        for k,b in files.items():
            dest=a.out/k
            dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open("xb") as f:f.write(b)
    print(sha256(sums(files)).hexdigest())
