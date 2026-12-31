"""Compile the isolated test package only. No installation or active kernel calls."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import review

if __name__=="__main__":
    if not sys.platform.startswith("linux"):raise SystemExit("use Linux with Go and a preloaded module cache")
    files=review.readonly(Path(sys.argv[1]))
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        base=Path(tmp)
        for k,b in files.items():
            path=base/k
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(b)
        (base/"review_test.go").write_bytes((HERE/"review_test.go").read_bytes())
        (base/"tmp").mkdir(mode=0o700)
        env=dict(os.environ,GOTOOLCHAIN="local",GOWORK="off",GOPROXY="off",
                 GOFLAGS="-mod=readonly",CGO_ENABLED="0",TMPDIR=str(base/"tmp"),GOCACHE=str(base/"cache"))
        subprocess.run(["go","test","-count=1","-run","Review32$","-v","."],cwd=base,check=True,env=env)
