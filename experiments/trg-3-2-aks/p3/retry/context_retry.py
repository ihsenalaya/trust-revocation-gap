"""Materialize only the exact P3 3.2 inputs and the supplemental changes."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import context


def inputs(root):
    if context.materialize(root,None)!="872c75c72d9846dd26a0e04c012e5755cfe69d38cf2d6731a86911ce8fd68c14":
        raise ValueError("P3 3.2 inputs")
    values=dict(context.files(root))
    for name in ("proof.go","proof_test.go","fair.go","fair_test.go","patch_retry.py"):
        values[name]=(HERE/name).read_bytes()
    values["mount.py"]=(HERE.parent/"confirmation"/"mount.py").read_bytes()
    base=values["Dockerfile"].decode().split("FROM $"+"{REGISTRY}/trg/d88-p3fix")[0]
    if base.count("RUN set -eu; sha256sum")!=1: raise ValueError("Dockerfile")
    base=base.replace("WORKDIR /parent/operator",
        "COPY patch_retry.py proof.go proof_test.go fair.go fair_test.go /extension/\nWORKDIR /parent/operator")
    base=base.replace("/extension/patch32.py","/extension/patch_retry.py")
    base=base.replace("^Test(P3Fix|PC|PG)","^Test(P3Fix|PC|PG|PR)")
    tail=(HERE/"Dockerfile.tail").read_bytes()
    values["Dockerfile"]=base.encode()+tail
    return values


def materialize(root,dest):
    values=inputs(root)
    manifest="".join(f"{sha256(b).hexdigest()}  {key}\n" for key,b in sorted(values.items()))
    if dest is not None:
        dest.mkdir()
        for key,b in values.items():
            (dest/key).parent.mkdir(exist_ok=True,parents=True)
            with (dest/key).open("xb") as f:f.write(b)
    return sha256(manifest.encode("ascii")).hexdigest()


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--aks-root",type=Path,required=True)
    p.add_argument("--dest",type=Path)
    opt=p.parse_args()
    print(materialize(opt.aks_root,opt.dest))
