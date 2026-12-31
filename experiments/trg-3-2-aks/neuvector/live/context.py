"""Produce isolated NV decision-only operator image for ACR, no Azure calls."""
from pathlib import Path
import hashlib
import argparse
import sys
HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]
sys.path.insert(0,str(LAB/"images"))
import context as base
PARENT="db6fd00ccf92aeb8143a34f3e1b569047a7ff6decc2612cfcb87a2dc4e8e9d3f"
PLAN="e90fc016e7d5d023dc1eb3239f4423328d1bdff219cf40682f1d72a16422bf9c"
def sha(blob):
    return hashlib.sha256(blob).hexdigest()

def files(operator):
    data=base.project("control",operator.resolve(),None)
    if sha(base.sums(data))!=PARENT:raise ValueError("control image parent")
    for path in ("http_plan.json","adapter/overlay.py","adapter/decision.go","adapter/decision_test.go"):
        data[base.NEW_PATH+"neuvector/"+path]=base.regular(HERE.parent/path,PLAN if path=="http_plan.json" else None)
    text=data["compile.sh"].decode()
    before='with src.with_name("build-pilot.sh").open("x") as f:'
    if text.count(before)!=1:raise ValueError("compile hook")
    text=text.replace(before,r'''anchor="go build -trimpath -buildvcs=false -mod=readonly -ldflags '-s -w' -o operator32 ./cmd"
if text.count(anchor)!=1:
    raise ValueError("NV hook")
text=text.replace(anchor,'python3 -I -B "$here/../neuvector/adapter/overlay.py" stage\n'
    'gofmt -w internal/controller/{trg31,trg31_effects,nv32_*}.go\n'
    "go test -buildvcs=false -mod=readonly -count=1 -run '^TestNV32' -v ./internal/controller\n"+anchor)
'''+before)
    data["compile.sh"]=text.encode()
    data["SHA256SUMS"]=base.sums({k:v for k,v in data.items() if k not in ("Dockerfile","SHA256SUMS")})
    return data

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--operator",required=True,type=Path)
    p.add_argument("--dest",type=Path)
    args=p.parse_args()
    payload=files(args.operator)
    if args.dest:
        args.dest.mkdir(mode=0o700,exist_ok=False)
        for k,b in payload.items():
            dest=args.dest/k
            dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open("xb") as f:f.write(b)
    print("nv-control",sha(base.sums(payload)))
