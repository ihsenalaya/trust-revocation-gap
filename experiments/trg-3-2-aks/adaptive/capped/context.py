"""Materialize the pinned image context. No Azure operations."""
import argparse
import hashlib
from pathlib import Path
import re
here=Path(__file__).resolve().parent
def sha(data):
    return hashlib.sha256(data).hexdigest()
pins={
    "p5q/fetch.py":"83522e19efc337593b7f90501a4cdb4ce4b0c16fa1b4d8e91b836d6c1cce9962",
    "hc/extend.py":"d55e93d0eed16f614b571c0520cdc6668499f1b8bea6f46028b2fa0b4a138ee7",
    "adaptive88/adaptive88.patch":"569d90a8ffb151ddc0b92dc310e93cc934fd9fe57d5abe41fed032f9775e6f8a",
    "adaptive88/multitrust.sha256":"63398e2b25bd69302d9ae0dd48385448903bd4fd70488e98566911c9da60ce2e",
    "adaptive88/tests/controller_test.go":"8e37fa120223d6f1a162c364a2bc5ea710207a118c0182faf600281b7429f7c2",
    "adaptive88/tests/fleet_test.go":"d132b24bc0ba10e381870235e0811f062d12240024eb7f289fc29f3829c19e4b",
    "adaptive88/window/SHA256SUMS":"2dd977ce99fe7db73831e50db73b8305cfc9edfd9f09f72a2e9c6b0d38869d23",
}
def collect(aks):
    out={}
    def add(name,pin):
        b=(aks/name).read_bytes()
        if sha(b)!=pin: raise ValueError(name)
        out[name]=b
    for name,pin in pins.items():add(name,pin)
    for line in out["adaptive88/multitrust.sha256"].decode().splitlines():
        pin,name=line.split("  ")
        add("multitrust/"+name,pin)
    for line in out["adaptive88/window/SHA256SUMS"].decode().splitlines():
        pin,name=line.split("  ")
        if name in ("Dockerfile","window.go","window_test.go","window.patch"):
            add("adaptive88/window/"+name,pin)
    digest=(here/"binary.sha256").read_text().strip()
    if not re.fullmatch("[0-9a-f]{64}",digest):raise ValueError("binary pin")
    for f in ("apply.py","limits.go","limits_test.go","gate_test.go"):
        out["capped/"+f]=(here/f).read_bytes()
    parent=out.pop("adaptive88/window/Dockerfile").decode()
    build,base=parent.split("FROM $")
    build+=r"""COPY capped /cap
RUN set -eu; \
    python3 -I -B /cap/apply.py; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false ./internal/trgtrace ./internal/fleet; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -v -run '^Test(HCRank|Adaptive88|MultiSignedAudit|MultiGetBudget|MultiKubeBudget|AuditWithheld)' ./internal/controller; \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o /adaptive88d ./cmd; \
    go mod verify; \
    echo 'PIN  /adaptive88d' | sha256sum -c -
""".replace("PIN",digest)
    out["Dockerfile"]=(build+"FROM $"+base.replace("USER 10001:10001",
        "COPY --from=build /adaptive88d /adaptive88d\nUSER 10001:10001")+
        "RUN echo '"+digest+"  /adaptive88d' | sha256sum -c -\n").encode()
    return out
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
    print("Dockerfile sha256",sha(files["Dockerfile"]),len(files),"files")
