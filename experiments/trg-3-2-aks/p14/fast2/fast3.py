"""Unique technical retry of the invalid fast02 pre-clock phase. No change to Fast02 runtime."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import clockcheck

if hashlib.sha256((HERE/"fast2.py").read_bytes()).hexdigest()!="1e8f18b278fa14483f32295784d26750b812128e1c2e609aab736092b55ae265":
    raise ValueError("fast2-pin")
import fast2 as v2
need,sha,pack,r=v2.need,v2.sha,v2.pack,v2.r
UNIT,IMAGE,BINARY,STRATUM,CONTEXT=v2.UNIT,v2.IMAGE,v2.BINARY,v2.STRATUM,v2.CONTEXT
ATTEMPT="v32fast03"
PREVIOUS="v32fast02"
RAW="3cc0e05e45664567588ff54668007845bdac6a796850134f13a541814a5ef772"
RESULT="d363236dcc18ac8a0ea13cd516939030944dd8f612d5627d26297c18dbddaa45"
code=v2.code
P,fresh,S,U=v2.P,v2.fresh,v2.S,v2.U

def identity(unit,attempt,image,binary,retry):
    need((unit,attempt,image,binary,retry)==(UNIT,ATTEMPT,IMAGE,BINARY,PREVIOUS),"retry-identity")

def predecessor(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root=r.context.AKS):
    """Run on both original dictionaries prior to any collector submission."""
    need((unit,attempt,operator_sha,image_sha)==(UNIT,PREVIOUS,BINARY,IMAGE),"previous")
    _,_,d,result=v2.unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    need(sha(a["raw.json.gz"])==RAW and sha(a["result.json"])==RESULT and
         result["status"]=="invalid" and result["stage"]=="clock" and result["error"]=="offset" and
         not d.get("t0") and not d.get("commit") and not d.get("uids") and
         not d["signed"] and not d["operator"] and not d["api"] and not d["access"],"previous-receipt")
    _,fx=r.parent(Path(aks_root))
    replay=fx.base("replay")
    nodes=d["nodes"]
    need(len(nodes)==2 and len({n["ready"]["boot"] for n in nodes.values()})==2,"two-nodes")
    local=[replay.clock_series(d["controller_clock"])]
    checks=[]
    for node in nodes.values():
        local.append(replay.clock_series(node["before"]["clock"]))
        obs=clockcheck.bounds(node["before"]["offset"])
        need(obs["low_ns"]<=obs["high_ns"],"offset-disjoint")
        checks.append([obs["low_ns"],obs["high_ns"]])
    need(any(lo>clockcheck.U or hi < -clockcheck.U for lo,hi in checks),"no-confirmed-offset")
    return dict(attempt=PREVIOUS,status="invalid",stage="clock",error="offset",two_equal=True,
                raw_sha256=RAW,result_sha256=RESULT,offset_ns=sorted(checks),local_span_ns=local)

def control(allow_pending):
    # Only the single-attempt predicate changes in the pinned Fast02 reader.
    edits=[('d["plan"]["attempt"]=="v32fresh01" and d["plan"]["retry_of"] is None',
            'd["plan"]["attempt"]=="v32fast03" and d["plan"]["retry_of"]=="v32fast02"')]
    if allow_pending:
        edits.append(('else ("failed","applied")','else ("pending",)'))
    module=v2.parent.source_module(v2.P/"fresh/fresh.py",
        "0492a153e601dbd12c24829b6b36e794394e0d07ae778dc180c5667fc8b3489c",edits)
    module.STRATUM,module.ATTEMPT,module.BINARY,module.IMAGE=STRATUM,ATTEMPT,BINARY,IMAGE
    module.unpack=unpack
    if allow_pending:
        quiet,_=module.old_controls()
        snapshots=mod.lifecycle()
        module.old_controls=lambda:(quiet,snapshots)
    return module

mod=v2.compose()
mod.ATTEMPT,mod.identity,mod.challenge=ATTEMPT,identity,control
reader=mod.reader

def binding(raw,nodes):
    proof,rows=clockcheck.checked(raw,raw)
    need(len(nodes)==2 and set(proof["nodes"])=={sha(n.encode()) for n in nodes},"different-nodes")
    need(clockcheck.bounds(rows)["within"],"offset")
    return dict(attempt=PREVIOUS,raw_sha256=RAW,result_sha256=RESULT,
                clock_sha256=sha(raw),clock_b64=base64.b64encode(raw).decode())

def render(root,image,binary,cluster,ns,tail,stdin):
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--clock-proof",required=True,type=Path)
    opt,tail=p.parse_known_args(tail)
    bundle=mod.render(root,image,binary,cluster,ns,tail,stdin)
    cfg,=[x for x in bundle["items"] if x["kind"]=="ConfigMap" and x["metadata"]["namespace"]=="trg-q1"]
    plan=json.loads(cfg["data"]["input.json"])
    plan["retry_proof"]=binding(opt.clock_proof.read_bytes(),plan["nodes"])
    cfg["data"]["input.json"]=pack(plan).decode()
    return bundle

def unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root):
    verifier,old,d,result=mod.unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    plan=d["plan"]
    proof=plan["retry_proof"]
    raw=base64.b64decode(proof["clock_b64"],validate=True)
    need(binding(raw,plan["nodes"])==proof,"retry-proof")
    return verifier,old,d,result

def verify(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root=r.context.AKS):
    args=(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    _,_,d,_=unpack(*args)
    result=mod.verify(*args)
    result.update(retry_of=PREVIOUS,predecessor_raw_sha256=RAW,predecessor_result_sha256=RESULT,
                  clock_check_sha256=d["plan"]["retry_proof"]["clock_sha256"])
    return result

def receipt(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root=r.context.AKS):
    args=(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    unpack(*args)
    return mod.receipt(*args)

cleanup=mod.cleanup

def profile():
    return v2.parent.source_module(HERE/"profile2.py",
      "40de55851f65b2eb13ba424e21feb9107a21112accc770c9585f3f8fdb4a3c22",
      [(',"v32fast02")',',"v32fast03")'),('if expected=="v32fast02":','if expected=="v32fast03":'),
       ('current["attempt"]=="v32fast02"','current["attempt"]=="v32fast03"'),
       ('"candidate":"v32fast02"','"candidate":"v32fast03"')])

if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--aks-root",type=Path,default=r.context.AKS)
    for name in ("image-sha","operator-sha","cluster-uid","namespace-uid"):
        p.add_argument("--"+name,required=True)
    opt,tail=p.parse_known_args()
    output=render(opt.aks_root,opt.image_sha,opt.operator_sha,opt.cluster_uid,opt.namespace_uid,tail,sys.stdin.buffer.read())
    print(json.dumps(output,separators=(",",":")))
