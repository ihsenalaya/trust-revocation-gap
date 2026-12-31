"""Restrict H to a demonstrated G vs HG Medium delay regression."""
import argparse, csv, io, re, sys, tempfile
from pathlib import Path
from hashlib import sha256
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import context

G=context.parent("prepare.py")
one=context.once
binary=context.binary_pin()
DIGEST_G="sha256:2b48d4f7331f76712d9d564786b63a29556a931d7f1c66824f9979fd37ff42c9"
ELIGIBLE={"h07":"f1d0856c19450ffc59b2d2105ef44cca75065968914c4ad0d780888f36d321c7"}

def baseline(block):
    path=HERE.parents[2]/"results/hg07"/(block+".csv")
    raw=path.read_bytes().replace(b"\r\n",b"\n")
    if path.is_symlink() or sha256(raw).hexdigest()!=ELIGIBLE[block]:
        raise ValueError("G controls")
    rows=list(csv.DictReader(io.StringIO(raw.decode())))
    hg,g=[next(r for r in rows if r["priority"]=="Medium" and r["version"]==v) for v in ("HG","G")]
    if not (len(rows)==12 and all(r["block"]==block and r["withdrawals"]=="4" and r["tau_s"]=="9"
                                 for r in rows) and hg["direction"]=="slower" and
            float(g["rmst30_lo_ns"])>float(hg["rmst30_hi_ns"])):
        raise ValueError("no demonstrated Medium regression")
    return rows

def make(aks,dest,digest):
    if digest==DIGEST_G or not re.fullmatch("sha256:[0-9a-f]{64}",digest):
        raise ValueError("use a new H image")
    for block in ELIGIBLE:
        baseline(block)
    with tempfile.TemporaryDirectory() as work:
        path=Path(work)/"g"
        G.make(aks,path,digest)
        files={f.name:f.read_bytes().decode() for f in path.iterdir() if f.name!="SHA256SUMS"}
    for f,t in files.items():
        t=t.replace("A88G","A88H").replace("adaptive88g","adaptive88h")
        files[f]=t.replace("A32G","A32H").replace("a32g-","a32h-").replace("adaptive32g-hg-v1","adaptive32h-hg-v1")
    layout=one(files["layout.py"],G.binary,binary)
    full={"h07":(39,39,7,["A88H"]),"h09":(43,43,9,["A88H"])}
    matrix={b:full[b] for b in ELIGIBLE}
    files["layout.py"]=one(layout,"MATRIX="+repr(full),"MATRIX="+repr(matrix))
    files["render.ps1"]=files["render.ps1"].replace('"h07","h09"',','.join('"'+b+'"' for b in matrix))
    files["trial.py"]=one(files["trial.py"],'file_sha(Path("/adaptive88h"))==WINDOW',
        'file_sha(Path("/adaptive88g"))=="'+G.binary+'" and file_sha(Path("/adaptive88h"))==WINDOW')
    files["review.py"]=one(files["review.py"],"(5000,6050,8610)","(5000,6025,8610)")
    comp=one(files["compare.py"],'((a,"hg"),(z,"g"))','((a,"hg"),(z,"h"))')
    files["compare.py"]=re.sub(r"\bg_", "h_",comp)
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
