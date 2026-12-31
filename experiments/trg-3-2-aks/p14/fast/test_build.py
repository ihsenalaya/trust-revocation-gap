"""Compile integrated P14 changes in a clean, offline Linux module. No cluster."""
from hashlib import sha256
from pathlib import Path
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parent))
import context_fast as fast

def check(root,operator):
    parent=fast.HERE.parents[2]/"trg-3-1-ebpf-enforcement/lecture"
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
        print(fast.materialize(root,ctx),flush=True)
        run=lambda args:subprocess.run(args,cwd=module,check=True)
        for patch in (parent/"controller/integration.patch",ctx/"direct88/p14fix/order.patch"):
            run(["patch","-s","--batch","--fuzz=0","-p1","-i",str(patch)])
        for src in ("fleet","controller"):
            shutil.copytree(ctx/"multitrust"/src,module/"internal"/src,dirs_exist_ok=True)
        for src in ("barrier.go","barrier_test.go"):
            shutil.copy(ctx/"direct88/p14fix"/src,module/"internal/controller")
        shutil.copytree(ctx/"admission",module/"cmd/trg32")
        base=(ctx/"multitrust/overlay.py").read_text().split('inject(Path("cmd/trg31/guard.go")')[0]
        extend=(ctx/"hc/extend.py").read_text().split("# Admit repeated namespaces")[1].split("# Guard the exact wiring")[0]
        run([sys.executable,"-I","-B","-c",base+"\n# "+extend])
        prep=(ctx/"prepare32.py").read_text().replace('"/controller32"',repr(str(ctx/"controller32")))
        prep=prep.replace('"/extension/seed32.go"',repr(str(ctx/"seed32.go"))).replace('"/parent/operator"',repr(str(module)))
        run([sys.executable,"-I","-B","-c",prep])
        run(["gofmt","-w","internal/controller/state32.go","internal/controller/trg31.go","internal/controller/trg31_effects.go"])
        run([sys.executable,"-I","-B",str(ctx/"prepare_fast.py")])
        run(["gofmt","-w","internal/controller/trg31.go","internal/controller/trg31_effects.go"])
        run(["go","mod","edit","-require=github.com/evanphx/json-patch@v4.12.0+incompatible"])
        run(["go","test","-count=1","-mod=readonly","-buildvcs=false","-run","^Test(TRG32|P14Fence$)","./internal/controller","./cmd/trg32","./internal/fence32"])
        run(["go","build","-mod=readonly","-buildvcs=false","-trimpath","-o",str(tmp/"local-check"),"./cmd"])

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,required=True)
    p.add_argument("operator",type=Path)
    opt=p.parse_args()
    os.environ.update(CGO_ENABLED="0",GOWORK="off",GOPROXY="off",GOTOOLCHAIN="local",GOSUMDB="off",GOTELEMETRY="off")
    check(opt.aks_root,opt.operator)
