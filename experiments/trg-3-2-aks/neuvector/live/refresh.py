"""Render a private transport envelope. Only refresh.sh creates a Pod."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import pod

def render(base):
    cm,p=base["items"]
    expected=pod.render(p["spec"]["containers"][0]["image"].split("/",1)[0],
        cm["metadata"]["labels"]["trg31.io/nv-install"],
        p["spec"]["nodeSelector"]["kubernetes.io/hostname"],
        cm["metadata"]["annotations"]["trg31.io/nv-namespace-uid"])
    if base!=expected:raise ValueError("foreign bridge render")
    return dict(base=expected,bootstrap=(HERE/"refresh_bootstrap.py").read_text(encoding="utf-8"))

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    parser.add_argument("--out",required=True,type=Path)
    opt=parser.parse_args()
    os.umask(0o077)
    result=render(json.loads(opt.original.read_bytes()))
    raw=(json.dumps(result,sort_keys=True,separators=(",",":"))+"\n").encode()
    with opt.out.open("xb") as f:f.write(raw)
    print(hashlib.sha256(raw).hexdigest())
