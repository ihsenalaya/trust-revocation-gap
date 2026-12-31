"""Reproduce the isolated H5R edition from the H5 notification lock, offline."""
import argparse,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import contexts as C
from contexts import need,sha,replace
import edition as E
import report as H
PINS={
    "edition.py":"e1e16bb5b44c9f61f2b2c018034324654756b4b9ffe36af8531ee86ed2136d58",
    "report.py":"733e497b65d03321bf38b5912197a5c86dee770ff7c936e26ea687786cdab2ee",
    "report_tail.py":"f2269d10d21ce893418d2f562a3b2676830535b4438b7e909fce1c208b547b73",
    "delays.py":"7fdc82e54c0c6fff32762f2059a6c8ebad922ec4c067614bce77fa11ba92c1b9",
    "build.py":"080bab64bec95c0e7df43dfea7caf32440946c6138c08eb2c7463f5f90b16779",
    "pool/render.py":"c99276c438105b7ebb2f0cf79aca82876fd33ce620ebbc45598641894938c461",
    "pool/review.py":"ee0b28f68a26d3fe739dd0c87cd0d013b2a1a1dfc279682b8e3473fbd8208e17",
    "pool/transport.sh":"9e9daffbe1a25b1a7f9041f70a4ef859f93c1f2d15b67802bb460ab52eb2933f",
}
def base(k):
    path=HERE.parent/k
    src=path.read_bytes().replace(b"\r\n",b"\n")
    need(not path.is_symlink() and sha(src)==PINS[k],k)
    return src.decode()
for k in PINS:base(k)

def files(root,http,control):
    s=replace(base("edition.py"),'suffix="-h5q" if qual else "-h5"','suffix="-h5q" if qual else "-h5r"')
    s=replace(s,"nv32h-h5","nv32h-h5r",4)
    s=replace(s,"count_towards_h5=True","count_towards_h5r=True")
    need(http not in (H.HTTP,H.CONTROL) and control not in (H.HTTP,H.CONTROL),"new_artifacts")
    f=E.module(s,E.__file__).make(root.resolve(),http,control,False)
    need(f[E.N+"http_plan.json"]==C.PLAN,"H5R plan")
    k=E.L+"retire.ps1"
    f[k]=replace(f[k],b"^nv32h-0[1-8]-[12]$",b"^nv32h-0[1-8]-[12]-h5r$")
    f[k]=replace(f[k],b'$s.phase -cnotin @("qualification","comparison")',b'$s.phase -cne "comparison"')
    f[k]=f[k].split(b"function Invoke-TrgNvRelease {")[0]
    need(b"Invoke-TrgNvRelease" not in f[k] and b"function Test-TrgNvJournal" in f[k],"preserve_only")
    out={"comparison/"+key:data for key,data in f.items()}
    out["SHA256SUMS"]=C.B.sums(out)
    return out

if __name__=="__main__":
    cli=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("root","out"):cli.add_argument("--"+k,required=True,type=Path)
    for k in ("http","control"):cli.add_argument("--"+k,required=True)
    opt=cli.parse_args()
    f=files(opt.root,opt.http,opt.control)
    C.B.write(opt.out,f)
    print("H5R",sha(f["SHA256SUMS"]))
