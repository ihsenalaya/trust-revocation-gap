"""Negative controls on the real H05q 01-1 dual receipt, all in memory."""
import argparse
import copy
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import public
from cryptography.exceptions import InvalidSignature

def test(root,aks,path,observer):
    R,K,timing,scripts,base=public.load(root,aks,observer)
    files,h=K.load(path)
    doc=K.decode(files["render.json"])
    K.check(doc["contrast"]["treatment"]=="ebpf","expected_01_1")
    R.check_case(doc,R.CASES[0],observer)
    K.check(doc["contrast"]["script_sha256"]==scripts[0],"version")
    entry=K.reference(path,aks)
    R.summarize(path,entry,K,timing)
    cfg=K.L.clock_config(files)[1]
    raw,covered=K.L.controllers(files,cfg)
    start=K.decode(files["start.json"])
    clocks,_=K.L.clock_logs(files,doc["run"])
    _,members,logs,_=K.L.derive_http(files,doc,clocks)
    target=logs["target"]
    trust=dict(cluster_uid=cfg["ClusterUID"],namespace_uid=cfg["NamespaceUID"],image=cfg["Image"],
               source_key=cfg["SourceKeyB64"],decision_key=cfg["PublicKeyB64"],backend=cfg["Backend"])
    _,events=K.R.decisions(raw,covered,dict(config=cfg),trust,doc["position"],start)
    def call(f,rows):
        return K.V.activate(rows,members["target"],f,covered,start,events,True)
    baseline=call(files,target)
    K.check(len(covered)==46 and [x["generation"] for x in target if x["event"]=="apply"
            and x["generation"]>46]==[47],"expected_g47")
    def reject(f,rows):
        try:call(f,rows)
        except (ValueError, KeyError, InvalidSignature):return
        raise AssertionError("alteration accepted")
    doc47=K.decode(files["generation-47.json"])
    end=K.decode(doc47["Data"]["record"])
    for key in ("AnchorUID","RV","AnchorRV","channelUID"):
        tamper=copy.deepcopy(doc47)
        tamper[key]+="-invalid"
        reject(dict(files,**{"generation-47.json":K.pack(tamper)}),target)
    changed=dict(files)
    del changed["generation-47.json"]
    reject(changed,target)
    for k,i in (("ContainerID","envelope"),("TargetUID","envelope")):
        rows=copy.deepcopy(target)
        next(x for x in rows if x["event"]=="apply" and x["generation"]==47)[i][k]+="-invalid"
        reject(files,rows)
    rows=copy.deepcopy(target)
    next(x for x in rows if x["event"]=="sample" and x["seq"]==160)["generation"]=47
    reject(files,rows)
    for field in ("received_ns","index"):
        rows=copy.deepcopy(target)
        next(x for x in rows if x["event"]=="apply" and x["generation"]==47)[field]=1
        reject(files,rows)
    bank=K.lines(files["proof.log"])
    needle=next(x for x in bank if x["digest"]==end["Digest"])
    removed=K.P.consolidate([x for x in bank if x["digest"]!=end["Digest"]])
    reject(dict(files,**{"proof.log":removed}),target)
    needle["source_signature"]=doc47["Data"]["signature"]
    reject(dict(files,**{"proof.log":K.P.consolidate(bank)}),target)
    rows=[K.decode(line) for line in files["control.log"].splitlines() if line.startswith(b"{")]
    for field in ("previous_rv","scope_sha256","uid","signature"):
        altered=copy.deepcopy(rows)
        commit=next(x for x in altered if x["event"]=="trg32_journal_commit" and x["generation"]==47)
        if field=="signature":commit["data"][field]=rows[0].get("image","invalid")
        else:commit[field]+="-invalid"
        reject(dict(files,**{"control.log":K.P.consolidate(altered)}),target)
    K.check(call(files,target)==baseline and h==K.load(path)[1],"changed")
    print("16 rejected alterations, matching 80 s replay")

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--root",type=Path,required=True)
    cli.add_argument("--aks",type=Path,required=True)
    cli.add_argument("--observer",choices=("absent","passive"),required=True)
    cli.add_argument("dual",type=Path)
    opt=cli.parse_args()
    test(opt.root.resolve(),opt.aks,opt.dual,opt.observer)