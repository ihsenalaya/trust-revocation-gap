"""Projection of *verified* dual archives, same endpoints as results/drain/recalculate.py.

Run project(audit32, args, r) in the private reader after its original verify(*args).
The optional local CLI compares the public projection with the previous two
public projections. It does not authenticate archives or turn missing data into zeros.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

def require(ok,key):
    if not ok:raise ValueError(key)

def project(audit32,args,r):
    require(r==audit32.verify(*args),"reader mismatch")
    _,_,d,result=audit32.unpack(*args)
    expected=d["plan"]["attempt"]
    require(expected in ("v32fresh01","v32fast01","v32fast02") and
        r["replacement_test"]=="PASS" and r["status"]=="ok" and
        r["restart_collection"]=="recorded" and not r["counts_towards_p14"],"scope")
    for a in args[:2]:
        for name,f in [("raw_sha256","raw.json.gz"),("result_sha256","result.json")]:
            require(r[name]==hashlib.sha256(a[f]).hexdigest(),"receipt")
    t0,commit=d["t0"][1],d["commit"][1]
    require(t0<=commit,"origin")
    post=[x for x in d["api"] if x["a"][1]>=t0]
    first=next(j for j,x in enumerate(post) if not x["items"])
    require(first>0 and not any(x["items"] for x in post[first:]),"empty census")
    lo,hi=post[first-1]["a"][1],post[first]["b"][1]
    require(commit<=lo<hi,"interval")
    q=d["restart32"]
    records=list(map(json.loads,q["instrument"]["transport.jsonl"].splitlines()))
    path="/api/v1/namespaces/trg31-hc-u/configmaps/trg31-decision"
    updates=[x for x in records if x["method"]=="PUT" and x["path"].split("?")[0]==path]
    require(updates and all(x["code"]==200 and x["failed"] is False for x in records),"operator API")
    put=updates[-1]
    a,b=put["start_ns"],put["headers_ns"]
    require(lo<=b and a<=b,"terminal put")
    channel=q["snapshots"][-1]["public"]
    require(channel["data"]["state"]=="REVOKED" and channel["data"]["operational"]=="applied"
            and channel["rv"]==d["terminal32"][2]["rv"],"terminal channel")
    states=[x["public"]["data"]["operational"] for x in q["snapshots"]]
    require(all(x in ("pending","applied","failed") for x in states),"snapshot")
    # Exclusive attribution to one observed reconcile cycle, not an interpolation.
    require(len(q["requests"])==len(q["events"])==len(q["stale"]),"cycle counts")
    cycle,=[i for i,x in enumerate(q["requests"]) if x["write"][1]<=a<=b<=q["stale"][i][0][1]]
    fence=q["events"][cycle][1]
    issued=q["requests"][cycle]["write"][1]
    require(fence["Ready"] is True and fence["Live"]==0 and issued<=fence["UTC"]<=a,"terminal fence")
    start=q["requests"][cycle]["begin"]["before"][1]
    require(start<=issued,"terminal GET")
    hints=[e for _,e in q.get("fast_events",[]) if e["kind"]=="hint" and e["result"]=="empty" and
           (cycle==0 or e["sample"][1]>=q["stale"][cycle-1][0][1]) and e["sample"][1]<=start]
    require(len(hints)<=1,"hint count")
    sensor=None
    if hints:
        e=hints[0]
        u,v=e["pre"][1],e["sample"][1]
        require(u<=v<=start,"hint order")
        sensor=dict(empty_hint_ns=[u-commit,v-t0],delay_from_empty_to_hint_ns=[u-hi,v-lo],
                    hint_to_put_ns=[a-v,b-u],reads_after_hint=sum(
                        x["method"] in ("GET","LIST") and v<=x["start_ns"]<=a for x in records))
    base=dict(api_empty_ns=[lo-commit,hi-t0],last_put_ns=[a-commit,b-t0],
        after_empty_ns=[a-hi,b-lo],n_put=len(updates),states=states,decision_width=commit-t0,
        replacement_test=r["replacement_test"],new_instances=r["new_linux_instances"],new_pods=r["new_api_uids"],
        restart_test=r["restart_test"],result=r["result_sha256"])
    if expected=="v32fast02":
        if r["drain_test"]=="PASS":
            require(base["after_empty_ns"]==r["applied_minus_api_empty_ns"] and
                    base["last_put_ns"]==r["channel_applied_write_ns"] and
                    base["n_put"]==r["channel_puts_after_restart"]==1 and
                    q["withdrawal"][2]["data"]["operational"]=="pending" and
                    r["confirmed_initial_pending"] is True and
                    r["hint_to_applied_ns"]==(sensor["hint_to_put_ns"] if sensor else None),"profile mismatch")
    profile=dict(attempt=expected,**base,
        withdrawal_state_at_restart=q["withdrawal"][2]["data"]["operational"],
        state_counts=dict(Counter(states)),post_restart_http=len(records),
        post_restart_reads=sum(x["method"] in ("GET","LIST") for x in records),
        post_restart_writes=sum(x["method"] not in ("GET","LIST") for x in records),
        terminal_cycle=cycle+1,terminal_source_begin_ns=[start-commit,start-t0],
        terminal_source_to_fence_ns=fence["UTC"]-issued,terminal_fence_to_put_start_ns=a-fence["UTC"],
        last_put_elapsed_ns=b-a,empty_signal=sensor,drain_test=r.get("drain_test"),
        initial_pending=r.get("confirmed_initial_pending"),paired_reads=r.get("last_transition_overlapping_get_pairs"))
    print(json.dumps(profile,sort_keys=True,separators=(",",":")))
    return profile

def compare(previous,current):
    require(set(previous)=={"v32fresh01","v32fast01"} and current["attempt"]=="v32fast02","comparison set")
    require(current["drain_test"]=="PASS" and current["initial_pending"] is True,"unconfirmed candidate")
    out={}
    for name,row in previous.items():
        require(row["result"]!=current["result"] and row["replacement_test"]==current["replacement_test"]=="PASS",
                "missing or repeated measurement")
        diff={}
        for key in ("api_empty_ns","last_put_ns","after_empty_ns"):
            lo,hi=row[key]
            a,b=current[key]
            require(all(type(v) is int for v in (lo,hi,a,b)) and lo<=hi and a<=b,"interval")
            diff[key]=[a-hi,b-lo]
        diff["difference_in_channel_puts"]=current["n_put"]-row["n_put"]
        diff["strictly_shorter_after_empty"]=diff["after_empty_ns"][1]<0
        diff["overlap_after_empty"]=diff["after_empty_ns"][0]<=0<=diff["after_empty_ns"][1]
        out[name]=diff
    return {"candidate":"v32fast02","descriptive_only":True,"current_minus_reference":out}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("current",type=Path)
    p.add_argument("--previous",type=Path,default=Path(__file__).resolve().parents[2]/"results/drain/comparison.json")
    cmd=p.parse_args()
    print(json.dumps(compare(json.loads(cmd.previous.read_bytes()),json.loads(cmd.current.read_bytes())),indent=2))
