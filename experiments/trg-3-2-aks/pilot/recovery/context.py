"""Produce a sibling probe image, never an update to C11/C12 or their authorizations."""
from pathlib import Path
import argparse
import hashlib

HERE=Path(__file__).resolve().parent
SRC=HERE.parents[2]/"trg-3-1-ebpf-enforcement/lecture/verifier"
BASE="sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824"
PINS={
    "probe.py":"dc16b986378164cb33080a24e90dde45dc6aae34f0bf7f2c9dc799ef7d69f616",
    "evidence.py":"4c9e42223888cc181bf7da68313a953eac26c8dffe416bac009af111e1ddb7bf",
    "observer.py":"b5be985b1c0f7b6a085fef4358ff76ba7afd2b5549c3fe0547256edb77e55806",
}
OLD=b"                m=frame(c,min(self.j.end+STEP,time.monotonic_ns()+4*NS),buf)"
NEW=b"""                # Preserve the initial 4 s handshake guard. Once a valid persistent
                # frame established the stream, only the test boundary ends idle reading.
                fence=self.j.end+STEP
                if stream is None:
                    fence=min(fence,time.monotonic_ns()+4*NS)
                m=frame(c,fence,buf)"""

def sha(b):return hashlib.sha256(b).hexdigest()

def source(path):
    if path.is_symlink():raise ValueError("link")
    return path.read_bytes().replace(b"\r\n",b"\n")

def original():
    body={name:source(SRC/name) for name in PINS}
    if {k:sha(v) for k,v in body.items()}!=PINS:raise ValueError("source drift")
    return body

def files():
    data=original()
    p=data["probe.py"]
    if p.count(OLD)!=1 or NEW in p:raise ValueError("anchor")
    data["probe.py"]=p.replace(OLD,NEW)
    data["check_probe.py"]=source(HERE/"check_probe.py")
    pins={k:sha(v) for k,v in data.items()}
    data["Dockerfile"]=('''ARG REGISTRY
FROM @BASE@
USER 0:0
COPY evidence.py probe.py observer.py check_probe.py /opt/trg31/
RUN cd /opt/trg31 && chmod 0444 evidence.py probe.py observer.py check_probe.py && python3 -I -B -S -c "import hashlib,sys,pathlib; pins=@PINS@; assert all(hashlib.sha256(pathlib.Path(k).read_bytes()).hexdigest()==v for k,v in pins.items());sys.path.insert(0,'.');import evidence,probe,observer; print(sys.version)"
USER 10001:10001
RUN python3 -I -B -S /opt/trg31/check_probe.py
ENTRYPOINT ["python3","-I","-B","-S","/opt/trg31/probe.py"]
CMD []
'''.replace("@BASE@","$"+"{REGISTRY}/trg/hc-pilot@"+BASE).replace("@PINS@",repr(pins))).encode("ascii")
    return data

def main(dst):
    data=files()
    dst.mkdir(mode=0o700,parents=False,exist_ok=False)
    for k,b in data.items():
        with (dst/k).open("xb") as h:h.write(b)
    if {p.name:p.read_bytes() for p in dst.iterdir()}!=data:raise ValueError("copy")
    manifest="".join(sha(data[k])+"  "+k+"\n" for k in sorted(data))
    print(manifest,end="")
    print("context_sha256",sha(manifest.encode("ascii")))

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("out",type=Path)
    main(cli.parse_args().out)
