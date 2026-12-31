"""Read the original frozen qualification with strict additional end-of-window checks."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import public

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--root",type=Path,required=True)
    parser.add_argument("--aks",type=Path,required=True)
    parser.add_argument("--observer",choices=("passive","absent"),required=True)
    parser.add_argument("dual",type=Path,nargs="*")
    a=parser.parse_args()
    root=a.root.resolve()
    try:
        R,K,timing,scripts,base=public.load(root,a.aks,a.observer)
        if len(a.dual)!=1:
            result=R.examine(root,a.aks,a.dual,a.observer)
        else:
            p=a.dual[0]
            files,pin=K.load(p)
            doc=K.decode(files["render.json"])
            ix,=[i for i,c in enumerate(R.CASES) if c[1]==doc["contrast"]["treatment"]]
            R.check_case(doc,R.CASES[ix],a.observer)
            K.check(doc["contrast"]["script_sha256"]==scripts[ix],"version")
            entry=(K.read_combined if ix==2 else K.reference)(p,a.aks)
            result=dict(mode="verified_one_arm",counted=False,edition_sha256=R.LOCK,
                        phases=[R.summarize(p,entry,K,timing)])
            K.check(pin==entry["row"]["raw_sha256"]==K.load(p)[1],"changed")
        result["reader_tail_sha256"]=public.sha((public.HERE/"tail.py").read_bytes().replace(b"\r\n",b"\n"))
        print(json.dumps(result,sort_keys=True,allow_nan=False,indent=2))
    except Exception as exc:
        print(json.dumps(dict(verified=False,cause=type(exc).__name__,counted=False)))
        return 3
    return 0

if __name__=="__main__":sys.exit(main())