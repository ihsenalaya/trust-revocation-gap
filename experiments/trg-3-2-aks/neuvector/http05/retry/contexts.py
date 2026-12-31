"""H5R. Same HTTP05 parents, sixteen replacement names only. No admission of other IDs."""
import argparse,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import build as B
from build import need,sha,replace
TAIL="-h5r"
PLAN=B.plan(TAIL)
def context(kind,parent):
    # Reuse the same pristine input as HTTP05. Verify BOTH parent contexts.
    old=B.context(kind,parent)
    pin={"control":"9d2cfe01cf4421c424e7da5ac64e9371d0cd11e4233d0d5c8b0aa061d6331861",
         "http":"692edf137164278a1d767c4dd1589b65ec4f889f8f2ea060c180eab2d23c9d60"}
    need(sha(B.sums(old))==pin[kind],"H5 context")
    files={p.relative_to(parent).as_posix():p.read_bytes() for p in parent.rglob("*") if p.is_file()}
    need(sha(B.sums(files))==B.PIN[kind],"parent changed")
    if kind=="control":
        files[B.NV+"http_plan.json"]=PLAN
        k=B.NV+"adapter/overlay.py"
        files[k]=replace(files[k],B.PLAN.encode(),sha(PLAN).encode())
        k=B.NV+"adapter/decision_test.go"
        files[k]=B.suffix(files[k],4,TAIL)+b'''
func TestNVH5RNames(t *testing.T) {
    for _, old:=range []string{"nv32h-01-1", "nv32h-01-1-r1","nv32h-01-1-r2","nv32h-01-1-h5","nv32h-01-1-h5q","nv32h-01-1-h5rq"} {
        if _,found:=nvEngines[old]; found {t.Fatal("not H5R")}
    }
    if len(nvEngines)!=16 || nvEngines["nv32h-01-1-h5r"]!="TRG32" || nvEngines["nv32h-01-2-h5r"]!="NeuVector" {t.Fatal("names")}
}
'''
        files["SHA256SUMS"]=B.sums({k:v for k,v in files.items() if k not in ("Dockerfile","SHA256SUMS")})
    else:
        files["leaf.go"]=replace(files["leaf.go"],b"^nv32h-0[1-8]-[12]$",b"^nv32h-0[1-8]-[12]-h5r$")
        files["scoped.go"]=B.suffix(files["scoped.go"],20,TAIL)
        files["web_test.go"]=B.suffix(files["web_test.go"],1,TAIL)+b'''
func TestHTTP05RNames(t *testing.T) {
    for _,old:=range []string{"nv32h-01-1","nv32h-01-1-r1","nv32h-01-1-r2","nv32h-01-1-h5","nv32h-01-1-h5q","nv32h-01-1-h5rq"} {
        if runRE.MatchString(old) || arms[old]!="" {t.Fatal("not H5R")}
    }
    if len(arms)!=16 || arms["nv32h-01-1-h5r"]!="TRG32" || arms["nv32h-01-2-h5r"]!="NeuVector" {t.Fatal("names")}
}
'''
    return files

if __name__=="__main__":
    arg=argparse.ArgumentParser()
    arg.add_argument("kind",choices=B.PIN)
    arg.add_argument("parent",type=Path)
    arg.add_argument("out",type=Path)
    o=arg.parse_args()
    print(o.kind,B.write(o.out,context(o.kind,o.parent)))
