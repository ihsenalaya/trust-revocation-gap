"""Create two explicitly enumerated ACR build contexts. No network or Docker client."""
from pathlib import Path
from hashlib import sha256
import argparse
import re

HERE=Path(__file__).resolve().parent
LAB=HERE.parent
OLD=LAB.parent/"trg-3-1-ebpf-enforcement/lecture"
UPSTREAM="ab1805ff64697c4d782206bfa5f1c3568e38ebadd961237dd87e6c110ff6cc73"
FENCE="d566efa189eb866206d0148f6887dde636ae67c44009ef6b0464c52721b7f3b6"
TOOLCHAIN="c07ad0192a5eec754975ada4404a4c1f3a532a75e7f182bb80bd12bd6bb594fd"
BUILD="dfe87b1f6a408a7126a718cece307b190ef1fbb9106f39ac41f94e9039889a87"
ASSEMBLE="9d4ed220f571ee8c3594636d1950b6c1af0ab00ef89ad6254b41d407de078e95"
CONTROLLER="9266a926aba9f3c5483734a5f5b8c95ac7ec3b2c7bb4b19913d4f13c7a1c0f53"
OLD_PATH="src/trg-3-1-ebpf-enforcement/lecture/"
NEW_PATH="src/trg-3-2-aks/"
CONTENTS={
    "control":("controller/admission32.go","controller/admission32_test.go",
       "controller/state32.go","controller/state32_test.go","controller/fence32/intent.go",
       "controller/fence32/fence_test.go","controller/build.sh","controller/overlay.py"),
    "agent":("agent/assemble.py","agent/agent32.go","agent/agent32_test.go",
       "agent/internal/track32/store.go","agent/internal/track32/store_test.go",
       "agent/internal/track32/sync_linux.go","agent/internal/track32/sync_windows_test.go")
}
PINS={"pilot/overlay.py":"9b271bf71629fdcafc1551d7cababa20869a49525bc7da99e58c005447260de5",
      "controller/build.sh":BUILD,"controller/overlay.py":CONTROLLER,
      "agent/assemble.py":ASSEMBLE,"controller/fence32/fence.go":FENCE}


def regular(src,expected=None):
    if not src.is_file() or src.is_symlink() or src.resolve()!=src.absolute():
        raise ValueError(f"unapproved source: {src.name}")
    raw=src.read_bytes()
    if not raw or len(raw)>2**20 or (expected and sha256(raw).hexdigest()!=expected):
        raise ValueError(f"source mismatch: {src.name}")
    return raw


def parse(raw):
    seen=set()
    for line in raw.decode("utf-8").splitlines():
        digest,name=line.split("  ")
        if (not re.fullmatch("[0-9a-f]{64}",digest) or not re.fullmatch("[a-zA-Z0-9_./-]+",name)
            or name.startswith("/") or ".." in name or name in seen):
            raise ValueError("unexpected inventory")
        seen.add(name)
        yield name,digest


def sums(payload):
    return "".join(f"{sha256(b).hexdigest()}  {name}\n" for name,b in sorted(payload.items())).encode("ascii")


# GNU patch --batch -s --fuzz=0 -p1 is absent from the pinned ACR builder.
# Exactly three additions in two files. No output is accepted unless it is
# byte-for-byte identical to what GNU patch produced on the pinned sources.
PATCH_SHA="0d8cd98bfd1cee1d2f9ff5e18053311ed060053d3afd35f3001a8ae4f4f421a5"
PATCH_IO={
    "internal/controller/artifacttrustassessment_controller.go":(
        "cbfb674678e0557554c3f3efc8206e05b088f7188730e332e1619e97ad13dcb0",
        "168857dc236d11b3ed5fff15fbb49a391f67ef5f946f04c1c9823df54d8905f1",
        ((546,6,11),)),
    "internal/collector/controlledevidence.go":(
        "f201c5b9bfdfdd1e8b48439521bf8bdaf945c26999c3deb8498c3891ea8cdc61",
        "a695d814719646f3d634dc128f2ee1ad28cbe3aa097481578e6159cefeada50c",
        ((85,6,8),(201,6,9)))
}


def prepatch(payload):
    diff=payload[OLD_PATH+"controller/integration.patch"]
    if sha256(diff).hexdigest()!=PATCH_SHA:
        raise ValueError("integration patch drift")
    lines=diff.splitlines(keepends=True)
    root=NEW_PATH+"controller/prepared/"
    prepared={}
    for path,(before,after,hunks) in PATCH_IO.items():
        raw=payload["operator/"+path]
        if sha256(raw).hexdigest()!=before:
            raise ValueError("patch input drift")
        if lines[:2]!=[f"--- a/{path}\n".encode(),f"+++ b/{path}\n".encode()]:
            raise ValueError("patch path drift")
        del lines[:2]
        source=raw.splitlines(keepends=True)
        delta=0
        for num,nold,nnew in hunks:
            if lines.pop(0)!=f"@@ -{num},{nold} +{num+delta},{nnew} @@\n".encode():
                raise ValueError("patch position drift")
            chunk=lines[:nnew]
            del lines[:nnew]
            old=[x[1:] for x in chunk if x.startswith(b" ")]
            pos=num-1+delta
            if (len(old)!=nold or old!=source[pos:pos+nold]
                    or any(x[:1] not in (b" ",b"+") for x in chunk)):
                raise ValueError("patch context drift")
            source[pos:pos+nold]=[x[1:] for x in chunk]
            delta+=nnew-nold
        prepared[path]=b"".join(source)
        if sha256(prepared[path]).hexdigest()!=after:
            raise ValueError("patch output drift")
    if lines:
        raise ValueError("extra patch")
    prepared["PATCHED.sha256"]=sums(prepared)
    payload.update({root+k:v for k,v in prepared.items()})
    marker=b"for before,after in [(stage,"
    if payload["compile.sh"].count(marker)!=1:
        raise ValueError("builder drift")
    change=b"""for before,after in [('patch --batch -s --fuzz=0 -p1 < "$parent/controller/integration.patch"',
                      'cp "$here/prepared/internal/controller/artifacttrustassessment_controller.go" internal/controller/\\n'
                      'cp "$here/prepared/internal/collector/controlledevidence.go" internal/collector/\\n'
                      'sha256sum --strict -c "$here/prepared/PATCHED.sha256"'),
                     (stage,"""
    payload["compile.sh"]=payload["compile.sh"].replace(marker,change)


def project(kind,operator,aks):
    if kind not in CONTENTS: raise ValueError("unknown image")
    old=regular(OLD/"SHA256SUMS",UPSTREAM)
    payload={OLD_PATH+"SHA256SUMS":old}
    for path,digest in parse(old):
        if path.startswith(("controller/","admission/") if kind=="control" else "agent/"):
            payload[OLD_PATH+path]=regular(OLD/path,digest)
    if kind=="control":
        pins=list(parse(payload[OLD_PATH+"controller/base.sha256"]))
        if len(pins)!=28: raise ValueError("source count")
        for path,digest in pins:
            payload["operator/"+path]=regular(operator/path,digest)
    else:
        payload["toolchain.sh"]=regular(aks/"bgimage/toolchain.sh",TOOLCHAIN)
    for path in CONTENTS[kind]+("controller/fence32/fence.go","pilot/overlay.py"):
        payload[NEW_PATH+path]=regular(LAB/path,PINS.get(path))
    payload["Dockerfile"]=regular(HERE/(kind+".Dockerfile"))
    payload["compile.sh"]=regular(HERE/"compile.sh")
    if kind=="control":
        prepatch(payload)
    payload["SHA256SUMS"]=sums({k:v for k,v in payload.items() if k!="Dockerfile"})
    return payload


def materialize(operator,aks,dest=None):
    manifests={}
    for kind in CONTENTS:
        files=project(kind,operator.resolve(),aks.resolve())
        manifests[kind]=files
    if dest is not None:
        dest.mkdir(mode=0o700,parents=False,exist_ok=False)
        for kind,files in manifests.items():
            for name,raw in files.items():
                target=dest/kind/name
                target.parent.mkdir(parents=True,exist_ok=True)
                with target.open("xb") as h:
                    h.write(raw)
    return {kind:sha256(sums(payload)).hexdigest() for kind,payload in manifests.items()}


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--operator",type=Path,required=True)
    p.add_argument("--aks-root",type=Path,required=True)
    p.add_argument("--dest",type=Path)
    opt=p.parse_args()
    for k,h in materialize(opt.operator,opt.aks_root,opt.dest).items():
        print(f"{k} {h}")
