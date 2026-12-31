"""Materialize E only, reusing D's acquisition, safeguards and private replay."""
import argparse
import re
import sys
import tempfile
from pathlib import Path
from hashlib import sha256
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import context

D=context.parent("prepare.py")
one=D.one
binary=context.binary_pin()
DIGEST_D="sha256:eda96728c74884a89a9d6af61990a8e9189b19895d9ab009b55d68b31d9dc57a"

def make(aks,dest,digest):
    if digest==DIGEST_D:
        raise ValueError("use E digest")
    with tempfile.TemporaryDirectory() as work:
        path=Path(work)/"d"
        D.make(aks,path,digest)
        files={f.name:f.read_bytes().decode() for f in path.iterdir() if f.name!="SHA256SUMS"}
    for f,t in files.items():
        t=t.replace("A88D","A88E").replace("adaptive88d","adaptive88e")
        t=t.replace("A32D","A32E").replace("a32d-","a32e-").replace("adaptive32d-hg-v1","adaptive32e-hg-v1")
        files[f]=t
    files["layout.py"]=one(files["layout.py"],D.binary,binary)
    files["trial.py"]=one(files["trial.py"],'file_sha(Path("/adaptive88e"))==WINDOW',
        'file_sha(Path("/adaptive88d"))=="'+D.binary+'" and file_sha(Path("/adaptive88e"))==WINDOW')
    files["review.py"]=one(files["review.py"],
        "d=(3050,4350,5750) if budget==180 else (4550,6750,8750)",
        "d=(3050,4460,5570) if budget==180 else (4550,6840,8610)")
    comp=one(files["compare.py"],'((a,"hg"),(z,"d"))','((a,"hg"),(z,"e"))')
    files["compare.py"]=re.sub(r"\bd_", "e_",comp)
    for name,text in files.items():
        if name.endswith(".py"):compile(text,name,"exec")
    dest=Path(dest)
    dest.mkdir(exist_ok=False)
    for name,text in files.items():
        with (dest/name).open("xb") as f:f.write(text.encode())
    (dest/"SHA256SUMS").write_bytes("".join(sha256(text.encode()).hexdigest()+"  "+f+"\n"
        for f,text in sorted(files.items())).encode())

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--aks-root",type=Path,required=True)
    parser.add_argument("--dest",type=Path,required=True)
    parser.add_argument("--digest",required=True)
    args=parser.parse_args()
    make(args.aks_root,args.dest,args.digest)
