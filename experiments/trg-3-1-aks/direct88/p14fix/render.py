"""Generate one corrected attempt. Feed the original collector template on stdin."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fixlib


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--image-sha",required=True)
    p.add_argument("--operator-sha",required=True)
    p.add_argument("--baseline",required=True)
    args,tail=p.parse_known_args()
    fixlib.lock()
    raw=subprocess.check_output([sys.executable,"-I","-B",str(fixlib.PARENT/"render.py"),*tail],input=sys.stdin.buffer.read())
    bundle=fixlib.apply(json.loads(raw),args.image_sha,args.operator_sha,args.baseline)
    print(json.dumps(bundle,separators=(",",":")))

