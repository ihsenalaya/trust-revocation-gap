#!/usr/bin/env python3
"""Portage 2.1 du filtre 5862ed5. Lecture seule et double épinglage."""
import sys,json,hashlib,argparse
from pathlib import Path
import controle_TRG_5862ed5 as original
from controle_TRG_5862ed5 import require,unique_pairs
ROOT=Path(__file__).resolve().parents[1]
def pin():
    saved=ROOT/'continuation/inventory/protocol.sha256'
    independent=ROOT.parents[1]/'inventory/protocol-2.1.sha256'
    for f in (saved,independent):
        require(f.resolve()==f and f.is_file(),"empreinte externe absente")
    value=saved.read_text().strip()
    require(len(value)==64 and value==independent.read_text().strip(),"empreintes 2.1 discordantes")
    return value
def correspondence(prior,new):
    require(new["version"]=="2.1-kind" and new["previous_protocol_sha256"]==original.SHA and
            new["resume_commit"]=="5862ed52a6006419e8b965f59759e3e4362739ab" and new["stage"]=="frozen",
            "mauvaise filiation")
    for field in ("campaign","main","p2","supplementary","total","previous","parent_commit","parent_sha256","code","seed"):
        require(json.dumps(prior[field],sort_keys=True)==json.dumps(new[field],sort_keys=True),"plan divergent "+field)
    require(set(prior["inputs"])<=set(new["inputs"]) and set(prior["support"])<=set(new["support"]),"entrée d’origine absente")
    require(new["amendment"]["previous_sha256"]==original.SHA,"avenant différent")
def load(path):
    old=original.load_protocol(ROOT/'plans/protocol-2.0.yaml')
    data=Path(path).read_bytes()
    require(hashlib.sha256(data).hexdigest()==pin(),"protocole 2.1 non épinglé")
    p=json.loads(data,object_pairs_hook=unique_pairs)
    correspondence(old,p)
    return p
def evaluate(p,r,lane):
    require(type(r["by_experiment"]) is dict and all(type(v) is int for v in r["by_experiment"].values()),"sous-total non entier")
    return original.evaluate(p,r,lane)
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
