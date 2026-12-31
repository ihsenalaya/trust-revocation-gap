"""Offline test harness, no eBPF program execution. Never emits an image."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import context

if __name__=="__main__":
    env=dict(os.environ,GOTELEMETRY="off",GOPROXY="off",CGO_ENABLED="0",GOWORK="off",GOTOOLCHAIN="local",
             GOFLAGS="-mod=readonly",GOMAXPROCS="2")
    with tempfile.TemporaryDirectory(dir=HERE) as scratch:
        path=Path(scratch)/"tree"
        context.assemble(path)
        # embed requires an input even when the code path is never executed.
        # This temporary empty file is outside the ACR build and must fail its pin.
        with (path/"trg31.o").open("xb"):
            pass
        for args in (["go","vet","./..."],["go","test","-count=1","-v","./..."]):
            subprocess.run(args,cwd=path,env=env,check=True)
