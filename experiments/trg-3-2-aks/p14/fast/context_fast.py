"""Materialize only the pinned 3.2 P14 context with its drain extension."""
from pathlib import Path
import argparse
from hashlib import sha256
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import context

PARENT="92a94fdf94c9b8524b32fdd2bd8b18eb95f6f5138f22feb06a93aa0c475d1f8a"
BASE="6835027052236d684984b1ebf363e88e4c4f31fafe46fe4862d8a4a2a96433dd"
AKS=context.AKS

def materialize(root,dest):
    if context.materialize(root,None)!=PARENT:
        raise ValueError("P14 parent drift")
    files=dict(context.files(root))
    for name in ("drain.go","drain_test.go","prepare_fast.py"):
        files[name]=(HERE/name).read_bytes()
    base=files["Dockerfile"].decode()
    before='FROM '+"$"+'{REGISTRY}/trg/hc-pilot@sha256:'
    if base.count(before)!=1: raise ValueError("Dockerfile drift")
    head,tail=base.split(before)
    head=head[:head.index("    go build -mod=readonly")].rstrip()[:-1].rstrip()+'\n'
    head+=r'''COPY prepare_fast.py drain.go drain_test.go /extension/
RUN set -eu; \
    python3 -I -B /extension/prepare_fast.py; \
    gofmt -w internal/controller/drain*.go internal/controller/trg31.go internal/controller/trg31_effects.go; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -v -run '^Test(TRG32|P14Fence$)' ./internal/controller ./internal/fence32 ./cmd/trg32; \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o /trg-p5 ./cmd; \
    go mod verify; \
    sha256sum /trg-p5 | cut -d' ' -f1 > /operator.sha256; \
    sha256sum /trg-p5 /extension/prepare_fast.py internal/controller/drain.go internal/controller/drain_test.go
'''
    files["Dockerfile"]=(head+"FROM $"+"{REGISTRY}/trg/p1432@sha256:"+BASE+"\n"+tail.split("\n",1)[1]).encode()
    if dest is not None:
        dest.mkdir(exist_ok=False)
        for key,data in files.items():
            path=dest/key
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open("xb") as h:
                h.write(data)
    return sha256("".join(f"{sha256(b).hexdigest()}  {k}\n" for k,b in sorted(files.items())).encode()).hexdigest()

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,required=True)
    p.add_argument("--dest",type=Path)
    opt=p.parse_args()
    print(materialize(opt.aks_root,opt.dest))
