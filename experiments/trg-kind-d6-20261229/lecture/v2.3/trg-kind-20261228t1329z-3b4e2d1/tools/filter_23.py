"""Filiation 2.0 à 2.3 sur le même plan, filtres de couverture inchangés."""
import argparse,sys,json,hashlib
from pathlib import Path
import filter_22 as parent
from filter_22 import unique_pairs,require,evaluate,ROOT
PARENT='dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b'
J='f754198b9050a893e38096d2d3a8cbddf5aa28c00997b35c4419a1a1ce8ffd82'
def pin():
    f=ROOT/'continuation/inventory/protocol.sha256'
    g=ROOT.parents[1]/'inventory/protocol-2.3.sha256'
    require(all(p.resolve()==p and p.is_file() for p in (f,g)), 'missing independent pin')
    value=f.read_text().strip()
    require(len(value)==64 and value==g.read_text().strip(),'inconsistent protocol pins')
    return value
def load(path):
    old=parent.previous.original.load_protocol(ROOT/'plans/protocol-2.0.yaml')
    raw=(ROOT/'plans/protocol-2.1.yaml').read_bytes()
    require(hashlib.sha256(raw).hexdigest()==parent.PARENT,'wrong 2.1')
    first=json.loads(raw,object_pairs_hook=unique_pairs)
    parent.previous.correspondence(old,first)
    raw=(ROOT/'plans/protocol-2.2.yaml').read_bytes()
    require(hashlib.sha256(raw).hexdigest()==PARENT,'wrong 2.2')
    previous=json.loads(raw,object_pairs_hook=unique_pairs)
    require(previous['version']=='2.2-kind' and previous['previous_protocol_sha256']==parent.PARENT==previous['amendment']['previous_sha256'],'wrong ancestry')
    for k in ('campaign','main','p2','supplementary','total','previous','parent_commit','parent_sha256','code','seed','resume_commit'):
        require(json.dumps(previous[k],sort_keys=True)==json.dumps(first[k],sort_keys=True),'plan drift '+k)
    data=Path(path).read_bytes()
    require(hashlib.sha256(data).hexdigest()==pin(),'unexpected 2.3 protocol')
    v=json.loads(data,object_pairs_hook=unique_pairs)
    require(v['version']=='2.3-kind' and v['stage']=='frozen' and v['previous_protocol_sha256']==PARENT==v['amendment']['previous_sha256'] and v['conditions_22']==previous['amendment'] and v['parent_journal_sha256']==J and v['parent_journal_bytes']==892952,'wrong lineage')
    for k in set(previous)-{'support','inputs','previous_protocol_sha256','amendment','version','frozen_utc'}:
        require(json.dumps(v[k],sort_keys=True)==json.dumps(previous[k],sort_keys=True),'plan drift '+k)
    for k in ('inputs','support'):
        require(set(first[k])<=set(previous[k])<=set(v[k]),'missing pins')
    return v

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
