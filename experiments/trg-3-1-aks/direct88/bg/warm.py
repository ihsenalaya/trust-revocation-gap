"""Separate, fixed 15 s client start delay. Preserve every first sample and the base fence."""
import argparse
import copy
from hashlib import sha256
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
LOCK={
 "prepare.py":"d57e91aeca84f8f38ea0324e1487b670baba491d19294810e862d5c979f9dd3f",
 "wire.py":"55395be60450eaa088589ff12812f7f4a1e727b613ab53b178531eef097988e7",
 "audit_probe.py":"c2ae74e830fd548d0253a99cd66809534746cbc5f7c9576d0a308b0a586c50f6",
 "recheck.py":"008d51b5375f7888155167d8b4c18b8b2b8d4e4b896813d8e295ee8094824019",
}
for source,digest in LOCK.items():
    if sha256((ROOT/source).read_bytes().replace(b"\r\n",b"\n")).hexdigest()!=digest:
        raise ValueError("unexpected source: "+source)
import prepare as p
import audit_probe as audit
import recheck

CLIENTS=("blue","green","witness")
BASE="bg31-261230-01"
ARCHIVE=BASE+"-warm"
WAIT_NS=15000000000
WIRE=(ROOT/"wire.py").read_text(encoding="utf-8")
ANCHOR='    report("begin",binding=config["binding"])\n'
p.need(WIRE.count(ANCHOR)==1,"anchor")
WARM=WIRE.replace(ANCHOR,'    report("begin",binding=config["binding"],archive_run=run+"-warm",wait_ns=15000000000)\n    time.sleep(15)\n')
compile(WARM,"warm-client","exec")


def clients(a,servers):
    p.need(a.run==BASE,"existing run scope")
    p.scope(a)
    links=p.bind(a,servers)
    result=[]
    for role in CLIENTS:
        pod=p.pod(a,role,links)
        container,=pod["spec"]["containers"]
        p.need(container["command"][-1]==WIRE,"wire mismatch")
        container["command"][-1]=WARM
        result.append(pod)
    return dict(apiVersion="v1",kind="List",items=result)


def snapshot(a,d):
    p.scope(a)
    # Check the only changed field byte-for-byte before using the unmodified
    # parent's verifier on a private structural copy. No change to logs or source data.
    scoped=copy.deepcopy(d)
    for role in CLIENTS:
        row,=[r for r in scoped["pods"] if r["metadata"]["name"]=="bg-"+role]
        ctr,=row["spec"]["containers"]
        p.need(ctr["command"]==["python3","-I","-B","-S","-c",WARM],"unexpected client")
        ctr["command"][-1]=WIRE
    return recheck.identities(a,scoped)


def verify(a,d,strict=False):
    p.need(a.run==BASE,"existing run scope")
    verdict=audit.verify(BASE,d)
    verdict.update(archive_run=ARCHIVE,scope_run=BASE,delay_ns=WAIT_NS,
        client_sha256=sha256(WARM.encode()).hexdigest(),identity="NOT_CHECKED",observed_wait_ns={})
    errors=verdict["errors"]
    for role in CLIENTS:
        values=audit.rows(d.get(role,[]))
        try:
            begin=values[0]
            p.need(begin["event"]=="begin" and begin["archive_run"]==ARCHIVE and begin["wait_ns"]==WAIT_NS,
                   "wait metadata")
            start=values[1]
            p.need(start["event"]=="sample" and start["seq"]==1 and start["cycle"]==1,"first sample")
            wait=start["start"]-begin["mono"]
            verdict["observed_wait_ns"][role]=wait
            p.need(wait>=WAIT_NS,"delay")
            previous=begin["mono"]
            for row in values[1:-1]:
                p.need(row["event"]=="sample" and row["start"]>=previous,"ordered samples")
                previous=row["mono"]
        except (ValueError,TypeError,KeyError,IndexError):
            errors.append(role+"-warmup")
    if verdict["policy_readback"]!="MATCH":
        errors.append("missing-or-different-fence")
    if strict:
        try:
            verdict["pod_snapshot_sha256"]=snapshot(a,d)
            verdict["identity"]="MATCH"
        except (ValueError,TypeError,KeyError,IndexError,AttributeError):
            errors.append("workload-snapshot")
            verdict["identity"]="INCONCLUSIVE"
    if errors and verdict["control"]!="FAIL":
        verdict["control"]="INCONCLUSIVE"
    return verdict


if __name__=="__main__":
    arg=argparse.ArgumentParser()
    arg.add_argument("stage",choices=["clients","audit","recheck"])
    arg.add_argument("--run",required=True,choices=[BASE])
    arg.add_argument("--nodes",nargs=2)
    arg.add_argument("--registry")
    a=arg.parse_args()
    d=json.loads(sys.stdin.buffer.read().decode("utf-8-sig"),object_pairs_hook=audit.objpairs)
    if a.stage=="clients":
        print(json.dumps(clients(a,d),separators=(",",":")))
    else:
        result=verify(a,d,a.stage=="recheck")
        print(json.dumps(result,sort_keys=True))
        raise SystemExit(0 if result["control"]=="PASS" else 2)
