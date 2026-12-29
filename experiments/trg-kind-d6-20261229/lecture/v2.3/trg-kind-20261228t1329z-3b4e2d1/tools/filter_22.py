"""Contrôle strict de la filiation 2.2, 2.1 et 2.0 et de l'ordre gelé."""
from pathlib import Path
import json,sys,hashlib
import filter_21 as previous
from filter_21 import unique_pairs, require, evaluate
ROOT=Path(__file__).resolve().parents[1]
PARENT='696b9df1f620e74dda8da46137b6fe91560e44a289f7c79dcfd9ac2586e2c69f'
def pin():
    f=ROOT/'continuation/inventory/protocol.sha256'
    g=ROOT.parents[1]/'inventory/protocol-2.2.sha256'
    require(all(p.resolve()==p and p.is_file() for p in (f,g)), 'missing independent pin')
    value=f.read_text().strip()
    require(len(value)==64 and value==g.read_text().strip(),'inconsistent protocol pins')
    return value
def load(path):
    old=previous.original.load_protocol(ROOT/'plans/protocol-2.0.yaml')
    prior=(ROOT/'plans/protocol-2.1.yaml').read_bytes()
    require(hashlib.sha256(prior).hexdigest()==PARENT,'wrong 2.1 pin')
    p=json.loads(prior,object_pairs_hook=unique_pairs)
    previous.correspondence(old,p)
    data=Path(path).read_bytes()
    require(hashlib.sha256(data).hexdigest()==pin(),'unexpected 2.2 protocol')
    v=json.loads(data,object_pairs_hook=unique_pairs)
    require(v['version']=='2.2-kind' and v['previous_protocol_sha256']==PARENT and v['amendment']['previous_sha256']==PARENT and v['stage']=='frozen','wrong 2.2 identity')
    for k in ('campaign','main','p2','supplementary','total','previous','parent_commit','parent_sha256','code','seed','resume_commit'):
        require(json.dumps(v[k],sort_keys=True)==json.dumps(p[k],sort_keys=True),'plan drift '+k)
    require(set(p['inputs'])<=set(v['inputs']) and set(p['support'])<=set(v['support']),'omitted proof')
    return v

import argparse

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("lane",choices=("kindnet","p2","all"))
    parser.add_argument("--protocol",type=Path,default=Path("protocol.yaml"))
    parser.add_argument("--report",type=Path,required=True)
    opt=parser.parse_args()
    try:
        p=load(opt.protocol)
        result=evaluate(p,json.loads(opt.report.read_bytes(),object_pairs_hook=unique_pairs),opt.lane)
    except (OSError,ValueError,TypeError,KeyError,IndexError)as exc:
        print("Contrôle impossible — "+str(exc),file=sys.stderr)
        return 3
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return 0 if result["couverture_voie_suffisante"] else 2
if __name__=="__main__":sys.exit(main())
