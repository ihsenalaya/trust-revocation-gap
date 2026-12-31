"""Clock-only observation, same checked reader and thresholds under a fresh object name."""
import argparse
import hashlib
from pathlib import Path
import sys
import types
PRE=Path(__file__).resolve().parents[2]/"p14/fast2"
PIN="442f36717f4fea54d7ba62c6a8e6df6c92d34e69cda9adc9dd0307cddac8daac"
NAME="v32nv04-clock"
path=PRE/"clockcheck.py"
source=path.read_bytes()
if hashlib.sha256(source).hexdigest()!=PIN:raise ValueError("clock-source")
# Keep the already imported historical checker intact. This literal is also
# present inside the emitted relay and UID/RV retirement shell scripts.
clockcheck=types.ModuleType("clocknv_checked")
clockcheck.__file__=str(path)
exec(compile(source.replace(b"v32fast02-clock",NAME.encode()),str(path),"exec"),clockcheck.__dict__)
objects,render,checked,review,cleanup,bounds,sha,need=(
    getattr(clockcheck,key) for key in ("objects","render","checked","review","cleanup","bounds","sha","need"))
U,SCRIPT=clockcheck.U,clockcheck.SCRIPT
if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--registry",required=True)
    p.add_argument("--nodes",nargs=2,required=True)
    a=p.parse_args()
    print(render(a.registry,a.nodes),end="")
