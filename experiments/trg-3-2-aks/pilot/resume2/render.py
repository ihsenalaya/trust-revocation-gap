"""Fresh-2, pinned scripts and an external pin for the built manifest."""
import argparse
import hashlib
from pathlib import Path
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import diagnose as d

def emit(run,node,registry,digest):
    d.need(re.fullmatch(r"trg32-fresh-[au]-02",run),"run")
    d.need(re.fullmatch(r"sha256:[0-9a-f]{64}",digest)
           and digest not in (d.DIGEST,"sha256:"+"0"*64,re.search(r'^PIN="(sha256:[0-9a-f]{64})"',d.parent("context.py").pinned("replay.py"),re.M)[1]),"digest")
    m=d.parent("render.py")
    files=m.emit(run,node,registry,digest)
    # Bind this script to slot 02 as well as the compiled ELF wrapper.
    for name in ("run.sh","cleanup.sh"):
        files[name]=files[name].replace("trg32-fresh-[au]-[0-9][0-9]","trg32-fresh-[au]-02")
    return files

if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("run","node","registry","digest"):p.add_argument("--"+k,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    files=emit(a.run,a.node,a.registry,a.digest)
    a.out.mkdir(mode=0o700,exist_ok=False)
    for name,text in files.items():
        raw=text.encode()
        with (a.out/name).open("xb") as f:f.write(raw)
        print(hashlib.sha256(raw).hexdigest(),name)
