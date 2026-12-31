"""Prepare immutable H5M ACR contexts or an isolated edition, never a deployment."""
from pathlib import Path
import sys,argparse
sys.path.insert(0,str(Path(__file__).resolve().parent))
import sources as S
if __name__=="__main__":
    cli=argparse.ArgumentParser(allow_abbrev=False)
    args=cli.add_subparsers(dest='action',required=True)
    for k in ('http','control','tools'):
        p=args.add_parser(k,allow_abbrev=False)
        p.add_argument('parent',type=Path)
        p.add_argument('out',type=Path)
        if k=='tools':
            for key in ('http','control'):p.add_argument('--'+key,required=True)
    o=cli.parse_args()
    if o.action=='tools':
        f=S.M.files(o.parent,o.http,o.control)
        S.C.B.write(o.out,f)
        print("tools",S.sha(f["SHA256SUMS"]))
    else:
        f=S.C.context(o.action,o.parent)
        print(o.action,S.C.B.write(o.out,f))
