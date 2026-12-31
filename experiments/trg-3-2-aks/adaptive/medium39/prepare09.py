"""Second eligible block. Same executable, own frozen selection."""
from pathlib import Path
import argparse, sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"hg07"/"minimum"))
import prepare

DIGEST="sha256:66b63444133d92dca2c4a071ea944da3fc36554e4d59c20f26f7a83a29543ebb"
ELIGIBLE={"h09":"3d3751cb1b04eb3a0727e8e60b228b64a31f51289e85d6d452aa5fcacb445895"}

def make(aks,dest,digest):
    if digest!=DIGEST:raise ValueError("use the same H image")
    old=prepare.ELIGIBLE
    try:
        prepare.ELIGIBLE=ELIGIBLE
        prepare.make(aks,dest,digest)
    finally:
        prepare.ELIGIBLE=old

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,required=True)
    p.add_argument("--dest",type=Path,required=True)
    p.add_argument("--digest",required=True)
    args=p.parse_args()
    make(args.aks_root,args.dest,args.digest)
