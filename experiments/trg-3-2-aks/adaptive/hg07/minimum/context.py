"""Extend the pinned G image in a separate build context. No AKS access."""
import argparse, hashlib
from pathlib import Path
from types import SimpleNamespace
HERE = Path(__file__).resolve().parent
G = HERE.parent
PINS = {
    "context.py": "4a651fd638b1060a9dbb51673c3adcfbb571b4c84a0dd23e85e39c8f2121bcda",
    "build.py": "0c800306e951665fb9d305fce5172644720fc78de32f82cfd3f2d85d1b11bcff",
    "overlay.py": "b3d047d0fa47e0ffa06730381b708803f7dabd5b43db5f6b79ca2591f576d019",
    "prepare.py": "7c5a0408b46a0f6a24d1ab39412966da923124b5eca3dee20f6d7d5bef10b02a",
    "binary.sha256": "ccf2cd15d335465df8c5796ce35145b331759985adb2f48b2cd21fd9adfe5e5e",
}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def once(t,a,b):
    if t.count(a)!=1: raise ValueError("expected unique G fragment")
    return t.replace(a,b)

def parent(name):
    for k,h in PINS.items():
        if sha((G/k).read_bytes())!=h:
            raise ValueError("G drift "+k)
    body = (G/name).read_bytes().decode()
    env = dict(__file__=str(G/name),__name__="parent_G")
    if name=="prepare.py":
        body = once(body, "sys.path.insert(0,str(HERE))\nimport context", "")
        env["context"] = parent("context.py")
    exec(compile(body, name, "exec"), env)
    return SimpleNamespace(**env)

def binary_pin():
    pin=(HERE/"binary.sha256").read_text().strip()
    if pin!="d0853fdf6a5360570ce169e0afabe80d61ce7fa75a6f931116ec11205eadc621": raise ValueError("binary")
    return pin

def collect(aks):
    files=parent("context.py").collect(aks)
    files["minimum/overlay.py"]=(HERE/"overlay.py").read_bytes()
    build,base=files["Dockerfile"].decode().split("FROM $")
    digest=binary_pin()
    build+=r"""COPY minimum /minimum
RUN set -eu; \
    python3 -I -B /minimum/overlay.py; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false ./internal/trgtrace ./internal/fleet; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -v -run '^Test(HCRank|Adaptive88|MultiSignedAudit|MultiGetBudget|MultiKubeBudget|AuditWithheld)' ./internal/controller; \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o /adaptive88h ./cmd; \
    go mod verify; \
    echo 'PIN  /adaptive88h' | sha256sum -c -
""".replace("PIN",digest)
    files["Dockerfile"]=(build+"FROM $"+once(base,"USER 10001:10001",
        "COPY --from=build /adaptive88h /adaptive88h\nUSER 10001:10001")+
        "RUN echo '"+digest+"  /adaptive88h' | sha256sum -c -\n").encode()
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
    print("Dockerfile sha256",sha(files["Dockerfile"]),len(files),"files")
