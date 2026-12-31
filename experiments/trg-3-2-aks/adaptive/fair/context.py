"""Pinned E image plus a separate F binary. No registry access."""
import argparse,hashlib
from pathlib import Path
from types import SimpleNamespace
HERE=Path(__file__).resolve().parent
E=HERE.parent/"advance"
PINS={
    "build.py":"a2e2d918531cf9d602fa2915f59c6ef74925143f79314c7af5ca0e6a1257bb27",
    "context.py":"dff358a63f15ef423d3f4b6f0551a16bdfd4e5f94c3a6a083daa8e9be0d63353",
    "overlay.py":"7efd5fc5d1fa2d2b3a2ee33c2352445d42d1eee944e6549211690ad147cf97de",
    "prepare.py":"9fdce1539a998bdd3315c7cb46a889d23aaedc8632def0989b439fe78e6f192a",
    "advance_test.go":"8c38f3505a7483b9175aae4097000c907d0ff23768e9ecc80fa896280b33e381",
    "binary.sha256":"078ddf0ccbd349689669efb6f87e648dc8616db5d5a731876bbb014013009ab3",
}
def sha(data):
    return hashlib.sha256(data).hexdigest()

def once(t,a,b):
    if t.count(a)!=1: raise ValueError("expected unique E fragment")
    return t.replace(a,b)

def read_e(name):
    t=(E/name).read_bytes()
    if sha(t)!=PINS[name]:raise ValueError("E pin "+name)
    return t.decode()

def parent(name):
    for n in PINS:read_e(n)
    t=read_e(name)
    env=dict(__file__=str(E/name),__name__="parent_E")
    if name=="prepare.py":
        t=once(t,"sys.path.insert(0,str(HERE))\nimport context","")
        env["context"]=parent("context.py")
    exec(compile(t,name,"exec"),env)
    return SimpleNamespace(**env)

def binary_pin():
    pin=(HERE/"binary.sha256").read_text().strip()
    if pin!="fd833f74915768ce2fafc566943efc34f0ccb3b8c2c361a3fd74a9c3d14095ac":raise ValueError("binary")
    return pin

def collect(aks):
    files=parent("context.py").collect(aks)
    for n in ("overlay.py","fair_test.go"):files["fair/"+n]=(HERE/n).read_bytes()
    build,base=files["Dockerfile"].decode().split("FROM $")
    digest=binary_pin()
    build+=r"""COPY fair /fair
RUN set -eu; \
    python3 -I -B /fair/overlay.py; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false ./internal/trgtrace ./internal/fleet; \
    go test -mod=readonly -trimpath -count=1 -buildvcs=false -v -run '^Test(HCRank|Adaptive88|MultiSignedAudit|MultiGetBudget|MultiKubeBudget|AuditWithheld)' ./internal/controller; \
    go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o /adaptive88f ./cmd; \
    go mod verify; \
    echo 'PIN  /adaptive88f' | sha256sum -c -
""".replace("PIN",digest)
    files["Dockerfile"]=(build+"FROM $"+once(base,"USER 10001:10001",
        "COPY --from=build /adaptive88f /adaptive88f\nUSER 10001:10001")+
        "RUN echo '"+digest+"  /adaptive88f' | sha256sum -c -\n").encode()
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
