"""H5-only verified lookup for an application logged beyond sample 160."""
import argparse
import json
from pathlib import Path
import sys
import types

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import report as H
from build import need,sha,replace

PAIR="fd076bbabc9f80284022689d60152a4bca1f92579e3c575fccebf1142502bb48"
TAIL="b2c93ece77bf08a0de780ba86f83aebe4303b59d5022d031c5328deaf1d472d2"
LOAD=H.load

def checked_tail():
    path=HERE.parents[1]/"pilot/localnegative/tail.py"
    source=path.read_bytes().replace(b"\r\n",b"\n")
    need(not path.is_symlink() and sha(source)==TAIL,"tail_source")
    # Change only the scope binding. No combined treatment exists in H5.
    old=b'''    need(doc["phase"]=="qualification" and doc["run"] in
         ("nv32h-01-1-h5q","nv32h-01-2-h5q"),"not_qualification")
    cfg=K.config(files,doc) if doc["contrast"]["treatment"]==K.C.TREATMENT else K.L.clock_config(files)[1]'''
    new=b'''    need(doc["phase"]=="comparison" and doc["campaign"]=="nv32h-h5" and
         doc["position"] in K.H.positions() and doc["run"]==doc["position"]["id"]
         and doc["position"]["arm"]=="TRG32","not_nominal_trg")
    cfg=K.L.clock_config(files)[1]'''
    return H.E.module(replace(source,old,new),path).check_tail

def records(P,files,entries,proofs,start,verify):
    raw={P.decode(x["record"])["Generation"]:x for x in proofs}
    need(set(raw)==set(range(1,len(proofs)+1)),"window_generations")
    if all(x["generation"] in raw for x in entries if x["event"]=="apply"):
        return raw
    doc,cfg=P.L.clock_config(files)
    controller,covered=P.L.controllers(files,cfg)
    need(covered==proofs,"coverage")
    root=dict(cluster_uid=cfg["ClusterUID"],namespace_uid=cfg["NamespaceUID"],image=cfg["Image"],
              source_key=cfg["SourceKeyB64"],decision_key=cfg["PublicKeyB64"],backend=cfg["Backend"])
    _,events=P.R.decisions(controller,proofs,dict(config=cfg),root,doc["position"],start)
    ns=types.SimpleNamespace(**vars(P),P=P)
    late,extra=verify(ns,entries,files,proofs,start,events)
    dates={x["generation"] for x in late}
    need(dates and not dates.intersection(raw),"non_tail")
    for p in extra:
        n=P.decode(p["record"])["Generation"]
        if n in dates:
            need(n not in raw,"duplicate_tail")
            raw[n]=p
    need(dates.issubset(raw) and proofs==covered,"unresolved")
    return raw

def load(tools):
    P,X=LOAD(tools)
    verify=checked_tail()
    path=Path(P.__file__).resolve()
    body=path.read_bytes()
    need(sha(body)==PAIR,"pair_source")
    # Keep every original entry, every sample, the exact 80 s projection and
    # every verification step. Only the envelope lookup gets a second index.
    src=body[body.index(b"def reconcile(files,aks):"):body.index(b"def read(doc,aks):")]
    before=b'records={decode(p["record"])["Generation"]:p for p in proofs}'
    after=b'records=lookup(files,logs["target"],proofs,start)'
    env=dict(vars(P))
    env["lookup"]=lambda f,x,p,t:records(P,f,x,p,t,verify)
    exec(compile(replace(src,before,after),str(path),"exec"),env)
    P.reconcile=env["reconcile"]
    return P,X

def main():
    cli=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("tools","captures","aks","out","single"):cli.add_argument("--"+k,type=Path)
    cli.add_argument("--pairs",type=int,nargs="+")
    cli.add_argument("--public",action="store_true")
    mode=cli.add_mutually_exclusive_group()
    for k in ("check","write","validate"):mode.add_argument("--"+k,action="store_true")
    o=cli.parse_args()
    if o.single:
        need(o.tools and o.aks and not any((o.public,o.pairs,o.captures,o.out,o.check,o.write,o.validate))
             and o.single.is_file() and not o.single.is_symlink(),"single_path")
        P,_=load(o.tools)
        doc=P.decode(o.single.read_bytes())
        need(set(doc)=={"run","left","right","sha256"},"dual_fields")
        checked=P.read(doc,o.aks)
        need(checked["phase"]=="comparison" and checked["root"]["campaign"]=="nv32h-h5","scope")
        print(json.dumps({"verified_single":True,"paired":False,"raw_sha256":doc["sha256"]}))
        return
    need(o.out and o.pairs and (o.check or o.write or o.validate),"mode")
    H.load=load
    H.main(o)

if __name__=="__main__":
    try:main()
    except Exception as exc:
        print("Rejeu refusé — "+type(exc).__name__,file=sys.stderr)
        raise SystemExit(3)