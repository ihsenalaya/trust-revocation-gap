"""Independent R2 names for the sixteen entries of the HTTP04 scheduling table."""
import argparse
import sys
import re
from hashlib import sha256
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import build
from build import sums,replace,NV

PATTERN="nv32h-0[1-8]-[12]"
def physical(text,expected=16):
    out,n=re.subn('"('+PATTERN+')"',r'"\1-r2"',text)
    if n!=expected:raise ValueError("unexpected physical names")
    return out

def plan():
    raw=(Path(__file__).resolve().parents[1]/"http_plan.json").read_bytes()
    if sha256(raw).hexdigest()!=build.PLAN:raise ValueError("parent")
    return physical(raw.decode()).encode()

def context(src,kind):
    data={p.relative_to(src).as_posix():p.read_bytes() for p in src.rglob("*")
          if p.is_file() and not p.is_symlink()}
    if sha256(sums(data)).hexdigest()!={"http":build.HTTP,"control":build.CONTROL}[kind]:
        raise ValueError("wrong parent context")
    if kind=="control":
        data[NV+"http_plan.json"]=plan()
        k=NV+"adapter/overlay.py"
        data[k]=replace(data[k],build.PLAN.encode(),sha256(plan()).hexdigest().encode())
        k=NV+"adapter/decision_test.go"
        data[k]=physical(data[k].decode(),4).encode()+b'''
func TestNV32NamesR2(t *testing.T) {
    for name := range nvEngines {
        if len(name)!=13 || name[len(name)-3:]!="-r2" { t.Fatal("name") }
        l := nvFixture(t,name)
        must31(t,l.c.nvScope())
        for _, suffix := range []string{"","-r1","-r3"} {
            l.c.store.config.JournalName = name[:len(name)-3]+suffix
            if l.c.nvScope()==nil {t.Fatal("foreign journal")}
        }
    }
}
'''
        data["SHA256SUMS"]=sums({k:v for k,v in data.items() if k not in ("Dockerfile","SHA256SUMS")})
    else:
        data["scoped.go"]=physical(data["scoped.go"].decode(),20).encode()
        data["leaf.go"]=replace(data["leaf.go"],b"^nv32h-0[1-8]-[12]$",b"^nv32h-0[1-8]-[12]-r2$")
        data["web_test.go"]=physical(data["web_test.go"].decode(),1).encode()+b'''
func TestHTTPR2(t *testing.T) {
    for id := range arms {
        for _,suffix:=range []string{"","-r1","-r3"} {
            old:=id[:len(id)-3]+suffix
            if runRE.MatchString(old) || arms[old]!="" {t.Fatal("foreign trial")}
        }
    }
}
'''
    return data

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("kind",choices=("http","control"))
    p.add_argument("parent",type=Path)
    p.add_argument("--out",type=Path)
    a=p.parse_args()
    files=context(a.parent,a.kind)
    if a.out:
        a.out.mkdir(mode=0o700,exist_ok=False)
        for k,b in files.items():
            dest=a.out/k
            dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open("xb") as f:f.write(b)
    print(sha256(sums(files)).hexdigest())
