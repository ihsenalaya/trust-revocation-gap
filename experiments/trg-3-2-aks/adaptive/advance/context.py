"""Advance E context from the exact D files, with no cluster credentials."""
import argparse
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

HERE=Path(__file__).resolve().parent
D=HERE.parent/"capped"
PINS={
    "apply.py":"1f5db024c4bb542d4c42beb551d7ed402f397a5bcf0f7d201f588a57e47aae9d",
    "binary.sha256":"f7bff0bb1bda7daa262d162238befdc281b5a6fd92acdcbce4337ea32a111805",
    "build.py":"df5ce4c91653b1a6373a5c4fef3f2d7a9588e0cf0fe69e303f342eb8ee0b7b48",
    "context.py":"0e9cf634c7f06eb10595a63ac5b52ebaca1fb923c5be7bff28bade427232b5d9",
    "gate_test.go":"3891ba722552b25ed4bf74f1ba0f2747d1ab06f0a0d1013568f1c44ba975f465",
    "limits_test.go":"ccdda34e791f520a35f5fdc9d05180ecf8f675c1b4ebb01b04fa4f31e81b44e9",
    "limits.go":"835a8ef99940db4f88f0f4f23d7be4a4f3353bdc026286396903b7d5d2893242",
    "prepare.py":"8ee90861c0b190e560424b2dc56069b6cda90141e4c45801993bd08d2fe11711",
    "test_capped.py":"d883f079f7093725a97f0dde79064854977f24832226cb0b18cfaf48c3e6ed6b"
}
def checked(name):
    data=(D/name).read_bytes()
    if sha256(data).hexdigest()!=PINS[name]:
        raise ValueError(f"D pin {name}")
    return data.decode()

def parent(name):
    env=dict(__file__=str(D/name),__name__="parentD")
    exec(compile(checked(name),name,"exec"),env)
    return SimpleNamespace(**env)

def binary_pin():
    pin=(HERE/"binary.sha256").read_text().strip()
    if pin!="cfc9b9459ccb363059417323f6e77e9f68cbaf6ba59dac8673a7ba84d72e3f15":
        raise ValueError("binary")
    return pin

def collect(aks):
    for name in PINS:
        checked(name)
    files=parent("context.py").collect(aks)
    for name in ("overlay.py","advance_test.go"):
        files["advance/"+name]=(HERE/name).read_bytes()
    docker=files["Dockerfile"].decode()
    build,base=docker.split("FROM $")
    digest=binary_pin()
    build+=r"""COPY advance /advance
RUN set -eu; \
    python3 -I -B /advance/overlay.py; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false ./internal/trgtrace ./internal/fleet; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -v -run '^Test(HCRank|Adaptive88|MultiSignedAudit|MultiGetBudget|MultiKubeBudget|AuditWithheld)' ./internal/controller; \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o /adaptive88e ./cmd; \
    go mod verify; \
    echo 'PIN  /adaptive88e' | sha256sum -c -
""".replace("PIN",digest)
    if base.count("USER 10001:10001")!=1:
        raise ValueError("Dockerfile parent")
    files["Dockerfile"]=(build+"FROM $"+base.replace("USER 10001:10001",
        "COPY --from=build /adaptive88e /adaptive88e\nUSER 10001:10001")+
        "RUN echo '"+digest+"  /adaptive88e' | sha256sum -c -\n").encode()
    return files

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,required=True)
    p.add_argument("--dest",type=Path,required=True)
    a=p.parse_args()
    files=collect(a.aks_root)
    a.dest.mkdir(exist_ok=False)
    for name,data in files.items():
        path=a.dest/name
        path.parent.mkdir(exist_ok=True,parents=True)
        with path.open("xb") as f:f.write(data)
    print("Dockerfile sha256",sha256(files["Dockerfile"]).hexdigest(),len(files),"files")
