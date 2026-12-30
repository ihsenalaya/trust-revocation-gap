"""Independent reduction of the five non-sensitive Pod logs. No Kubernetes access."""
import argparse
import collections
import json
from pathlib import Path
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import prepare as p

ROLES=("sink","cross","witness","blue","green")


def objpairs(pairs):
    d=dict(pairs)
    p.need(len(d)==len(pairs),"duplicate-key")
    return d


def rows(data):
    if isinstance(data,str):
        return [json.loads(l,object_pairs_hook=objpairs) for l in data.splitlines() if l.strip()]
    p.need(isinstance(data,list),"log-shape")
    return data


def check_policies(run,items):
    from types import SimpleNamespace
    def normal(s):
        return {k:v for k,v in s.items() if not (k in ("ingress","egress") and not v)}
    def key(r):
        return r["metadata"]["namespace"],r["metadata"]["name"]
    wanted={key(r):normal(r["spec"]) for r in p.fence(SimpleNamespace(run=run)) if r["kind"]=="NetworkPolicy"}
    entries=[q for q in items if q["metadata"]["namespace"] in (p.LAB,p.SYS)]
    p.need(len(entries)==len(wanted),"policy-count")
    for item in entries:
        m=item["metadata"]
        p.need(item["kind"]=="NetworkPolicy" and not m.get("deletionTimestamp") and
               m["labels"][p.RUN]==run and m["uid"] and m["resourceVersion"] and
               normal(item["spec"])==wanted.pop(key(item)),"network-policy-drift")
    p.need(not wanted,"missing-policy")


def verify(run,d):
    p.need(re.fullmatch("[a-z][a-z0-9-]{1,28}[a-z0-9]",run),"run")
    streams={r:rows(d.get(r,[])) for r in ROLES}
    errors=[]
    failures=[]
    totals=collections.Counter()
    req=collections.Counter()
    reply=collections.Counter()
    pins=set()
    for role,records in streams.items():
        valid=all(row["run"]==run and row["role"]==role for row in records)
        p.need(valid,"wrong-source")
        if not records or any(x["mono"]>=y["mono"] for x,y in zip(records,records[1:])):
            errors.append(role+"-coverage")
        if role in ("sink","cross"):
            if not records or records[0]["event"]!="listening" or any(z["event"]!="reply" for z in records[1:]):
                errors.append(role+"-listener")
            reply.update((role,v["port"]) for v in records if v["event"]=="reply")
            continue
        tests=[("sink",8080,True),("sink",8081,role=="witness"),("cross",8080,role=="witness")]
        if role!="witness":
            tests.append(("metadata",80,False))
        tests=tests*3
        samples=[z for z in records if z["event"]=="sample"]
        if len(samples)!=len(tests) or len(records)!=len(tests)+2:
            errors.append(role+"-count")
        if not records or records[0]["event"]!="begin" or records[-1]["event"]!="end":
            errors.append(role+"-boundary")
        else:
            pins.add(records[0]["binding"])
            if records[-1]["n"]!=len(samples):
                errors.append(role+"-summary")
        for idx,v in enumerate(samples):
            k=(v["dest"],v["port"])
            good=idx<len(tests) and (*k,v["allow"])==tests[idx] and v["seq"]==idx+1
            if not good or v["cycle"]!=idx//(len(tests)//3)+1 or not v["start"]<=v["end"]<=v["mono"]:
                errors.append(role+"-sequence")
            if k==("sink",8080) or (role=="witness" and k in (("sink",8081),("cross",8080))):
                if v["observed"]=="echo":
                    totals["echo"]+=1
                    req[k]+=1
                else:
                    errors.append(role+"-witness")
            elif v["observed"] in ("connected","echo"):
                failures.append(role+"-"+k[0]+"-"+str(k[1]))
                totals["forbidden_connected"]+=1
            elif v["observed"]=="timeout" and v["end"]-v["start"]>=700000000:
                totals["timeout_"+k[0]]+=1
            else:
                errors.append(role+"-inconclusive-"+k[0])
    if len(pins)!=1 or not all(re.fullmatch("[a-f0-9]{64}",s) for s in pins):
        errors.append("binding")
    if req!=reply:
        errors.append("server-counts")
    policies="NOT_CHECKED"
    if "policies" in d:
        try:
            check_policies(run,d["policies"])
            policies="MATCH"
        except (ValueError,TypeError,KeyError):
            policies="DRIFT"
            errors.append("policy-readback")
    # These are observed TCP outcomes only. Never authorize a historical workload here.
    return dict(control="FAIL" if failures else "INCONCLUSIVE" if errors else "PASS",
                historical_approved=False,policy_readback=policies,
                errors=sorted(set(errors)),failures=sorted(failures),counts=dict(totals),
                log_sha256={k:p.hash_value(rows) for k,rows in streams.items()})


if __name__=="__main__":
    arg=argparse.ArgumentParser()
    arg.add_argument("--run",required=True)
    a=arg.parse_args()
    verdict=verify(a.run,json.loads(sys.stdin.buffer.read(),object_pairs_hook=objpairs))
    print(json.dumps(verdict,sort_keys=True))
    raise SystemExit(0 if verdict["control"]=="PASS" else 2)

