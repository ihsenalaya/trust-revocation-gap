"""Materialize only h07 and h09, in an isolated folder with its own image and replay."""
import argparse,ast,re,sys,tempfile
from pathlib import Path
from hashlib import sha256
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import context

E=context.parent("prepare.py")
one=context.once
binary=context.binary_pin()
DIGEST_E="sha256:e6c54aac252e165b64d8a32750fd83673f64e5a8f13afa674b6a1af1dad118c6"

def make(aks,dest,digest):
    if digest==DIGEST_E:raise ValueError("use new F digest")
    with tempfile.TemporaryDirectory() as work:
        path=Path(work)/"e"
        E.make(aks,path,digest)
        files={f.name:f.read_bytes().decode() for f in path.iterdir() if f.name!="SHA256SUMS"}
    for f,t in files.items():
        t=t.replace("A88E","A88F").replace("adaptive88e","adaptive88f")
        t=t.replace("A32E","A32F").replace("a32e-","a32f-").replace("adaptive32e-hg-v1","adaptive32f-hg-v1")
        files[f]=t
    layout=one(files["layout.py"],E.binary,binary)
    source,=[s for s in layout.splitlines() if s.startswith("MATRIX=")]
    matrix=ast.literal_eval(source[7:])
    subset={b:matrix[b] for b in ("h07","h09")}
    if subset!={"h07":(39,39,7,["A88F"]),"h09":(43,43,9,["A88F"])}:
        raise ValueError("unexpected technical rank")
    files["layout.py"]=one(layout,source,"MATRIX="+repr(subset))
    files["render.ps1"]=files["render.ps1"].replace('"h05","h06","h07","h08","h09","h10"','"h07","h09"')
    files["trial.py"]=one(files["trial.py"],'file_sha(Path("/adaptive88f"))==WINDOW',
        'file_sha(Path("/adaptive88e"))=="'+E.binary+'" and file_sha(Path("/adaptive88f"))==WINDOW')
    comp=one(files["compare.py"],'((a,"hg"),(z,"e"))','((a,"hg"),(z,"f"))')
    files["compare.py"]=re.sub(r"\be_", "f_",comp)
    r=one(files["review.py"],'def overhead(h,files,ctx,delay):',
          (HERE/"phase.py").read_text(encoding="utf-8")+'\n\ndef overhead(h,files,ctx,delay):')
    files["review.py"]=one(r,'extra=overhead(h,files,ctx,d["delay_ns"])',
        '''extra=overhead(h,files,ctx,d["delay_ns"])
        need(d["budget"]==120 and x["arm"]=="A88F","phase_scope")
        public["startup_f"]=phase_f(h,files,ctx)''')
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
