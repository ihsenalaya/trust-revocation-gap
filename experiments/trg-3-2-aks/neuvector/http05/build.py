"""Materialise only two local ACR contexts, using the sealed HTTP05 + event inputs."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

HERE=Path(__file__).resolve().parent
NV="src/trg-3-2-aks/neuvector/"
PIN={"http":"b3f0a1f8b01c84e0883517cc22888548c141a9c8c1efc5dedc824e949b6b12c6",
     "control":"2547cec1d55d2e6c9a2b360aa8480d16ee0a54e5ad41197b001d8c9a542c7d77"}
BASE="nv32h-0[1-8]-[12]"
PLAN="e90fc016e7d5d023dc1eb3239f4423328d1bdff219cf40682f1d72a16422bf9c"
def sha(b):return sha256(b).hexdigest()
def need(x,reason):
    if not x:raise ValueError(reason)
def sums(data):
    return "".join(f"{sha(b)}  {k}\n" for k,b in sorted(data.items())).encode()
def replace(s,a,b,n=1):
    need(s.count(a)==n,"unrecognised hook "+repr(a[:40]))
    return s.replace(a,b)
def suffix(s,count,tail="-h5"):
    raw,n=re.subn('"('+BASE+')"',r'"\1'+tail+'"',s.decode())
    need(n==count,"names")
    return raw.encode()
def plan(tail="-h5"):
    b=(HERE.parent/"http_plan.json").read_bytes()
    need(sha(b)==PLAN,"plan")
    return suffix(b,16,tail)

def context(kind,src):
    files={}
    for p in src.rglob("*"):
        need(not p.is_symlink(),"symlink")
        if p.is_file():files[p.relative_to(src).as_posix()]=p.read_bytes()
    need(sha(sums(files))==PIN[kind],"wrong parent context")
    if kind=="control":
        files[NV+"http_plan.json"]=plan()
        k=NV+"adapter/overlay.py"
        s=replace(files[k],PLAN.encode(),sha(plan()).encode())
        # Qualification IDs are deliberately outside the sixteen nominal positions.
        s=replace(s,b'    table="package controller',b'''    if [(r["id"],r["arm"]) for r in rows[:2]]!=[("nv32h-01-1-h5","TRG32"),("nv32h-01-2-h5","NeuVector")]:raise ValueError("qualification")
    rows += [dict(r,id=r["id"]+"q") for r in rows[:2]]
    table="package controller''')
        files[k]=s
        k=NV+"adapter/decision_test.go"
        files[k]=replace(suffix(files[k],4),b'len(nvEngines) != 16',b'len(nvEngines) != 18')+b'''
func TestNV32HTTP05(t *testing.T) {
    for _, old:=range []string{"nv32h-01-1","nv32h-01-1-r1","nv32h-01-1-r2","nv32h-02-1-h5q"} {
        if _,found:=nvEngines[old];found{ t.Fatal("prior or unplanned journal") }
    }
    if nvEngines["nv32h-01-1-h5q"]!="TRG32" || nvEngines["nv32h-01-2-h5q"]!="NeuVector" {t.Fatal("qualification")}
}
'''
        files["SHA256SUMS"]=sums({k:v for k,v in files.items() if k not in ("Dockerfile","SHA256SUMS")})
    else:
        files["leaf.go"]=replace(files["leaf.go"],b"^nv32h-0[1-8]-[12]$",b"^nv32h-(0[1-8]-[12]-h5|01-[12]-h5q)$")
        files["scoped.go"]=replace(suffix(files["scoped.go"],20),b"var arms=map[string]string{",
            b'var arms=map[string]string{\n "nv32h-01-1-h5q":"TRG32",\n "nv32h-01-2-h5q":"NeuVector",')
        files["web_test.go"]=replace(suffix(files["web_test.go"],1),b'len(arms) != 16',b'len(arms) != 18')+b'''
func TestHTTP05Names(t *testing.T) {
    for _,old:=range []string{"nv32h-01-1","nv32h-01-1-r1","nv32h-01-1-r2","nv32h-02-1-h5q"} {
        if runRE.MatchString(old) || arms[old]!="" {t.Fatal("prior or unplanned trial")}
    }
    if arms["nv32h-01-1-h5q"]!="TRG32" || arms["nv32h-01-2-h5q"]!="NeuVector" {t.Fatal("qualification")}
}
'''
    return files

def write(dest,files):
    dest.mkdir(mode=0o700,exist_ok=False)
    for k,b in files.items():
        p=dest/k
        p.parent.mkdir(parents=True,exist_ok=True)
        with p.open('xb') as f:f.write(b)
    return sha(sums(files))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("kind",choices=PIN)
    p.add_argument("parent",type=Path)
    p.add_argument("out",type=Path)
    a=p.parse_args()
    print(a.kind,write(a.out,context(a.kind,a.parent)))
