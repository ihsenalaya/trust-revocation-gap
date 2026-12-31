"""Static overlay of the pinned scoped renderer and UID/RV cleanup script."""
import argparse,hashlib,json,re,sys,types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import context as C

def adapt(name):
    src=C.pinned(name)
    return src.replace("trg32-link-", "trg32-fresh-").replace("/trg/d32-link@", "/trg/d32-fresh@")

def emit(run,node,registry,digest):
    m=types.ModuleType("scoped_fresh")
    exec(compile(adapt("render.py"),"scoped_fresh","exec"),m.__dict__)
    doc=m.render(run,node,registry,digest)
    if not re.fullmatch("trg32-fresh-[au]-[0-9]{2}",run) or not doc["leaf"].endswith("/trg/d32-fresh@"+digest):
        raise ValueError("foreign workload")
    return {"pilot.json":json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n",
            "run.sh":adapt("run.sh"),"cleanup.sh":adapt("cleanup.sh")}

def main():
    parser=argparse.ArgumentParser()
    for arg in ("run","node","registry","digest"):parser.add_argument("--"+arg,required=True)
    parser.add_argument("--out",required=True,type=Path)
    opt=parser.parse_args()
    files=emit(opt.run,opt.node,opt.registry,opt.digest)
    opt.out.mkdir(exist_ok=False,mode=0o700)
    for name,val in files.items():
        raw=val.encode()
        with (opt.out/name).open("xb") as f:f.write(raw)
        print(hashlib.sha256(raw).hexdigest(),name)
if __name__=="__main__":main()
