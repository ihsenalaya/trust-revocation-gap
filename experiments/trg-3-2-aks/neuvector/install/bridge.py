"""Produce a separate adapter bundle. Only change the namespace and API DNS names."""
from pathlib import Path
import hashlib
import sys

HERE=Path(__file__).resolve().parents[1]
SOURCES={
    "plan.py":"cba1bd529d22755d903e6957d629faebf5da69d9e94365f3713c8dfb2fa0f4c2",
    "plan.json":"2cd8f535ea0b6c0136e17731de5c62270df36a6ed29401b490809c2a507990d9",
    "http_plan.py":"8523d470f49526ea5ef934f1a48c5660eb18d33eb69fe7fd947cd73a7bbb2f1f",
    "adapter.py":"6071abffcc1408d21274d23cf991dab6e0f25c628092eade30beb476fa57c2dd",
    "readiness.py":"010a30e65d740fa4fbbab6bd960683780fdee180508ef7e390d1758eddb1d45d",
    "adapter/probe.py":"0cdc97e0c87818b965bcde0b1aecbee5a1afd9c9be54d07fddcf5b16a1f14bd8",
}
def sha(b):
    return hashlib.sha256(b).hexdigest()

def content():
    out={}
    for name,pin in SOURCES.items():
        raw=(HERE/name).read_bytes()
        if sha(raw)!=pin:
            raise ValueError("parent "+name)
        if name=="adapter.py":
            old=b"neuvector-svc-controller-api.neuvector.svc"
            if raw.count(old)!=2:
                raise ValueError("DNS")
            raw=raw.replace(old,b"neuvector-svc-controller-api.trg32-nv.svc")
        if name=="readiness.py":
            if raw.count(b'NS="neuvector"')!=1:
                raise ValueError("namespace")
            raw=raw.replace(b'NS="neuvector"',b'NS="trg32-nv"')
        if name.endswith(".py"):
            compile(raw,name,"exec")
        out[name]=raw
    return out

if __name__=="__main__":
    if len(sys.argv)!=2:
        raise SystemExit("bridge.py NEW_PRIVATE_DIR")
    doc=content()
    dest=Path(sys.argv[1])
    dest.mkdir(exist_ok=False)
    (dest/"adapter").mkdir()
    for path,b in doc.items():
        (dest/path).write_bytes(b)
    (dest/"SHA256SUMS").write_bytes("".join(sha(b)+"  "+k+"\n" for k,b in sorted(doc.items())).encode())
