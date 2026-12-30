"""Local build of the Go controller delta. The full HC telemetry assembly is an ACR task."""
from pathlib import Path
import argparse
from hashlib import sha256
import os
import shutil
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).parent.resolve()))
import context


def check(root,operator):
    parent=context.HERE.parents[1]/"trg-3-1-ebpf-enforcement/lecture"
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td)
        module=tmp/"operator"
        module.mkdir()
        def copy(src,dst,pin):
            b=src.read_bytes()
            if sha256(b).hexdigest()!=pin:raise ValueError(src)
            dst.parent.mkdir(parents=True,exist_ok=True)
            dst.write_bytes(b)
        for line in (parent/"controller/base.sha256").read_text().splitlines():
            pin,name=line.split("  ")
            copy(operator/name,module/name,pin)
        pins={line.split("  ")[1]:line.split("  ")[0] for line in (parent/"SHA256SUMS").read_text().splitlines()}
        for name in ("trg31.go","trg31_test.go","trg31_effects.go","metrics31.go","trace31.go"):
            copy(parent/"controller"/name,module/"internal/controller"/name,pins["controller/"+name])
        ctx=tmp/"ctx"
        context.materialize(root,ctx)
        run=lambda args:subprocess.run(args,cwd=module,check=True)
        run(["patch","-s","--batch","--fuzz=0","-p1","-i",str(parent/"controller/integration.patch")])
        for package in ("fleet","controller"):
            shutil.copytree(ctx/"multitrust"/package,module/"internal"/package,dirs_exist_ok=True)
        # Reproduce the HC patch chain from the pinned local inputs.
        base=(ctx/"multitrust/overlay.py").read_text().split('inject(Path("cmd/trg31/guard.go")')[0]
        extend=(ctx/"direct88/p3/extend.py").read_text().split("# Keep canonical uniqueness")[1]
        adapt=(ctx/"direct88/p3fix/adapt.py").read_text().split('exec(compile(src.read_bytes(),str(src),"exec"))')[1]
        code=(ctx/"patch32.py").read_text().split('exec(compile(src.read_bytes(),str(src),"exec"))')[1]
        for name in ("renew.go","renew_test.go","conflict.go","conflict_test.go"):
            f="p3fix" if name.startswith("renew") else "p3conflict"
            shutil.copy(ctx/"direct88"/f/name,ctx/name)
        body=base+"\n# "+extend+"\n"+adapt+"\n"+code
        run([sys.executable,"-I","-B","-c",body.replace('"/extension"',repr(str(ctx)))])
        run(["go","mod","edit","-require=github.com/evanphx/json-patch@v4.12.0+incompatible"])
        run(["go","test","-count=1","-mod=readonly","-buildvcs=false","-run","^Test(P3Fix|PC|PG)","./internal/controller"])
        run(["go","build","-mod=readonly","-buildvcs=false","-trimpath","-o",str(tmp/"local-check"),"./cmd"])


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,default=context.AKS)
    p.add_argument("operator",type=Path)
    opt=p.parse_args()
    os.environ.update(CGO_ENABLED="0",GOWORK="off",GOPROXY="off",GOTOOLCHAIN="local",GOSUMDB="off")
    check(opt.aks_root,opt.operator)

