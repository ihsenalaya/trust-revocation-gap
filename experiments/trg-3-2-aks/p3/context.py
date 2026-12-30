"""Public-only ACR build input. No Azure operations."""
import argparse
from hashlib import sha256
from pathlib import Path
import re

HERE=Path(__file__).resolve().parent
AKS=HERE.parents[1]/"trg-3-1-aks"


def files(root):
    for line in (root/"adaptive88/multitrust.sha256").read_text().splitlines():
        digest,name=line.split("  ")
        if not re.fullmatch("[a-z0-9._/-]+",name) or ".." in name or name.startswith("/"):
            raise ValueError("multitrust filename")
        key="multitrust/"+name
        blob=(root/key).read_bytes()
        if sha256(blob).hexdigest()!=digest:raise ValueError("multitrust pin")
        yield key,blob
    for name in ("adaptive88/multitrust.sha256","p5q/fetch.py","hc/extend.py","direct88/p3/extend.py",
                 "direct88/p3fix/adapt.py","direct88/p3fix/renew.go","direct88/p3fix/renew_test.go",
                 "direct88/p3fix/audit.py","direct88/p3v2/audit.py",
                 "direct88/p3conflict/conflict.go","direct88/p3conflict/conflict_test.go"):
        yield name,(root/name).read_bytes()
    for name in ("Dockerfile","patch32.py","accepted.go","accepted_test.go","mount32.py"):
        yield name,(HERE/name).read_bytes()


def materialize(root,dest):
    sources=dict(files(root))
    manifest="".join(f"{sha256(b).hexdigest()}  {key}\n" for key,b in sorted(sources.items()))
    if dest is not None:
        dest.mkdir()
        for name,value in sources.items():
            (dest/name).parent.mkdir(exist_ok=True,parents=True)
            with (dest/name).open("xb") as f:f.write(value)
    return sha256(manifest.encode("ascii")).hexdigest()


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--aks-root",type=Path,default=AKS)
    p.add_argument("--dest",type=Path)
    opt=p.parse_args()
    print(materialize(opt.aks_root,opt.dest))

