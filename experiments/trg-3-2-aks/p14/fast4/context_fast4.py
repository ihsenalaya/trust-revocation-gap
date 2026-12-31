"""Fast04. Only add the bounded initial observations before the unmodified final fence."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"fast2"))
import context_fast2 as parent

AKS=parent.AKS
PIN="710f8ca96353ead0f309a60048fe719bbeec982b7ff580f0260905765fcee0cc"

def materialize(root,dest):
    if sha256(Path(parent.__file__).read_bytes()).hexdigest()!="2b114d8ec52cc22be67a8e2a22923705e60ec012fc9acc4d389bad056e83fa30":
        raise ValueError("renderer changed")
    with tempfile.TemporaryDirectory() as td:
        frozen=Path(td)/"fast2"
        if parent.materialize(root,frozen)!=PIN:
            raise ValueError("fast2 parent")
        files={p.relative_to(frozen).as_posix():p.read_bytes() for p in frozen.rglob("*") if p.is_file()}
    for name in ("converge.go","converge_test.go"):
        files[name]=(HERE/name).read_bytes()
    files["prepare_fast.py"]+=b"\n"+(HERE/"prepare_initial4.py").read_bytes()
    docker=files["Dockerfile"].decode()
    for before,after in [("COPY prepare_fast.py baseline.go","COPY prepare_fast.py converge.go converge_test.go baseline.go"),
                         ("gofmt -w internal/controller/baseline*.go","gofmt -w internal/controller/converge*.go internal/controller/baseline*.go"),
                         ("sha256sum /trg-p5 internal/controller/baseline*.go","sha256sum /trg-p5 internal/controller/converge*.go internal/controller/baseline*.go")]:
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
