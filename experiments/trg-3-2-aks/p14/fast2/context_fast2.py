"""Reproducible context for the independent, early-bound P14 variant."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"fast"))
import context_fast as parent

AKS=parent.AKS
PIN="d092a8db08044f4bc1cbaf662a3f456b1379bfc78c26e81bf39c3a2399ee5cb4"

def materialize(root,dest):
    if parent.materialize(root,None)!=PIN:raise ValueError("fast parent")
    body=(HERE.parent/"fast/context_fast.py").read_bytes()
    if sha256(body).hexdigest()!="7ac928871ccbF4aea37f6ad1c740f4e27f0642d0c83d8c55704b4706c02c6691".lower():
        raise ValueError("renderer changed")
    source=body.decode().split("    if dest is not None:",1)[0]+"    return files\n"
    ns={"__name__":"inputs","__file__":parent.__file__}
    exec(compile(source,"pinned-inputs","exec"),ns)
    files=ns["materialize"](root,None)
    for name in ("baseline.go","baseline_test.go"):
        files[name]=(HERE/name).read_bytes()
    files["prepare_fast.py"]+=b"\n"+(HERE/"prepare_initial.py").read_bytes()
    docker=files["Dockerfile"].decode()
    for before,after in [("COPY prepare_fast.py drain.go", "COPY prepare_fast.py baseline.go baseline_test.go drain.go"),
                         ("gofmt -w internal/controller/drain*.go", "gofmt -w internal/controller/baseline*.go internal/controller/drain*.go"),
                         ("sha256sum /trg-p5 /extension/prepare_fast.py","sha256sum /trg-p5 internal/controller/baseline*.go /extension/prepare_fast.py")]:
        if docker.count(before)!=1:raise ValueError("container context")
        docker=docker.replace(before,after)
    files["Dockerfile"]=docker.encode()
    if dest is not None:
        dest.mkdir(exist_ok=False)
        for key,data in files.items():
            path=dest/key
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open("xb") as h:h.write(data)
    return sha256("".join(f"{sha256(b).hexdigest()}  {k}\n" for k,b in sorted(files.items())).encode()).hexdigest()

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,required=True)
    p.add_argument("--dest",type=Path)
    opt=p.parse_args()
    print(materialize(opt.aks_root,opt.dest))
