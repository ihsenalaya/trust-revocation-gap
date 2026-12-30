"""Cross the final channel state with eviction responses after an independent replay."""
from collections import Counter
import re
import sys
import json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import audit

def summary(read,rank,attempt=1):
    output=audit.audit(read,rank,attempt)
    if not output["scientific_replay"]: raise ValueError("unverified")
    _,_,plan,_,_,files,_=audit._backup(read,rank,attempt,output["result_sha256"])
    channels=[s for s in audit.lines(files,"samples.jsonl") if s["kind"]=="channels"][-1]
    decision={}
    for n,z in channels["data"].items():
        data=z["trg31-decision-"+n]["data"]
        decision[n]=(data["state"], data["operational"])
    matrix=Counter()
    calls=Counter()
    for e in audit.lines(files,"transport.jsonl"):
        if e["method"]!="POST" or not e["path"].split("?")[0].endswith("/eviction"):
            continue
        match=re.search(r"/pods/(pf-[0-9]{2}-[0-9]{2})-[a-z0-9-]+/eviction",e["path"])
        if not match or match[1] not in decision: raise ValueError("unlinked")
        n=match[1]
        calls[n]+=1
        matrix[(e["code"],*decision[n])]+=1
    if len(decision)!=output["size"] or set(calls)!=set(decision) or any(t!=1 for t in calls.values()):
        raise ValueError("not one eviction per target")
    return dict(unit=output["unit"],size=output["size"],raw_sha256=output["raw_sha256"],
                last_observation_only=True,events=[
                    dict(http=code,state=state,operational=action,n=count)
                    for (code,state,action),count in sorted(matrix.items())])

if __name__=="__main__":
    base=[Path(p) for p in sys.argv[1:]]
    if len(base)!=2 or base[0].resolve()==base[1].resolve():raise ValueError("replicas")
    print(json.dumps([summary(lambda i,p:(base[i]/p).read_bytes(),n) for n in (1,2)],indent=2))
