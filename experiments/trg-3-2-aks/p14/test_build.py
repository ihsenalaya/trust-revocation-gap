"""Offline test of 3.1 + RS barrier + 3.2 + inherited descriptor. No image build."""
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
    parent=context.EXPERIMENTS/"trg-3-1-ebpf-enforcement/lecture"
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td)
        module=tmp/"operator"
        module.mkdir()
        def copy(src,dst,pin):
            b=src.read_bytes()
            if sha256(b).hexdigest()!=pin:
                raise ValueError(src)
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
        shutil.copytree(ctx/"admission",module/"cmd/trg32")
        run=lambda args:subprocess.run(args,cwd=module,check=True)
        for patch in (parent/"controller/integration.patch",ctx/"direct88/p14fix/order.patch"):
            run(["patch","-s","--batch","--fuzz=0","-p1","-i",str(patch.resolve())])
        for name in ("barrier.go","barrier_test.go"):
            shutil.copy(ctx/"direct88/p14fix"/name,module/"internal/controller"/name)
        # Reproduce the three insertions made to trg31.go by HC before the RS patch.
        overlay=(ctx/"multitrust/overlay.py").read_text().split('inject(base/"metrics31.go"')[0]
        pre=(ctx/"prepare32.py").read_text().replace('"/controller32"',repr(str(ctx/"controller32")))
        pre=pre.replace('"/parent/operator"',repr(str(module))).replace('"/extension/seed32.go"',repr(str(ctx/"seed32.go")))
        run([sys.executable,"-I","-B","-c",overlay+"\n"+pre])
        run(["go","mod","edit","-require=github.com/evanphx/json-patch@v4.12.0+incompatible"])
        run(["go","test","-count=1","-mod=readonly","-buildvcs=false","-run","^Test(TRG32|P14Fence$)",
             "./internal/controller","./cmd/trg32","./internal/fence32"])
        run(["go","build","-mod=readonly","-buildvcs=false","-trimpath","-o",str(tmp/"local-check"),"./cmd"])


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,default=context.AKS)
    p.add_argument("operator",type=Path)
    opt=p.parse_args()
    os.environ.update(CGO_ENABLED="0",GOWORK="off",GOPROXY="off",GOTOOLCHAIN="local",GOSUMDB="off")
    check(opt.aks_root,opt.operator)

