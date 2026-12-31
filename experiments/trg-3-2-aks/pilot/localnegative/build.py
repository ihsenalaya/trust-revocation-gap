"""Create a separate qualification-only HTTP05 context. No network or deploy."""
from hashlib import sha256
import argparse
from pathlib import Path
import os

HERE = Path(__file__).resolve().parent
PARENT = "692edf137164278a1d767c4dd1589b65ec4f889f8f2ea060c180eab2d23c9d60"

def fingerprint(files):
    return sha256("".join(sha256(files[k]).hexdigest()+"  "+k+"\n" for k in sorted(files)).encode()).hexdigest()

def once(body, a, b):
    if body.count(a)!=1:
        raise ValueError("unexpected parent")
    return body.replace(a,b)

def build(src):
    files={p.relative_to(src).as_posix():p.read_bytes().replace(b"\r\n",b"\n")
           for p in src.rglob("*") if p.is_file() and not p.is_symlink()}
    if fingerprint(files)!=PARENT:
        raise ValueError("HTTP05 named parent context mismatch: "+fingerprint(files))
    for f in ("negative.go","negative_test.go"):
        files[f]=(HERE/f).read_bytes().replace(b"\r\n",b"\n")
    files["Dockerfile"]=once(files["Dockerfile"],b"health.go ./",b"health.go negative.go negative_test.go ./")
    h=files["health.go"]
    h=once(h,b"type healthProbe struct {",b"type healthProbe struct {\n\tretired chan int64")
    h=once(h,b"if healthPorts == nil {",b"if healthPorts == nil {\n\t\t\tp.notifyLocal(row)")
    h=once(h,b"p.port = uint32(port)",b"p.port = uint32(port)\n\t\tp.notifyLocal(row)")
    h=once(h,b"if p.port != 0 {",b"if p.retired != nil { p.retired <- mono() }\n\tif p.port != 0 {")
    files["health.go"]=h
    w=once(files["web.go"],b'series(role+"_health"',b'startLocal()\n\t\t\tseries(role+"_health"')
    files["web.go"]=once(w,b"workers.Wait()",b"workers.Wait()\n\tfinishLocal()")
    return files

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("src",type=Path)
    p.add_argument("dst",type=Path)
    a=p.parse_args()
    os.umask(0o077)
    files=build(a.src)
    a.dst.mkdir(exist_ok=False)
    for k,data in files.items():
        dest=a.dst/k
        dest.parent.mkdir(exist_ok=True)
        with dest.open("xb") as f:f.write(data)
    print(fingerprint(files))
