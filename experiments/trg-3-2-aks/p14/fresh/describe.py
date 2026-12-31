"""Descriptive analysis after scope-changed. The pre-existing verdict is immutable."""
from pathlib import Path
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fresh

need=fresh.need


def evolution(d,run):
    final=dict(zip(("journal","anchor","public","journal_after"), d["terminal32"]))
    order=("journal","anchor","public","assessment","deployment","source","policy","journal_after")
    identities={}
    origin=d["commits32"][-1][1]["post"][1]
    last_time=run["requests"][0]["end"]["after"][2]
    stages=[]
    current=final["public"]["data"]
    need(current["state"]=="REVOKED" and current["operational"]=="applied","end")
    for pos,s in enumerate(run["snapshots"]):
        need(set(s)==set(order),"missing")
        for field in order:
            row=s[field]
            need(row["uid"] and row["rv"] and row["uid"]==identities.setdefault(field,row["uid"]),"identity")
            need(last_time<=row["before"][0]<=row["before"][2]<=row["after"][0]<=row["after"][2],"time")
            last_time=row["after"][2]
            if field in final:
                need(row["uid"]==final[field]["uid"],"end_identity")
                if field!="public":
                    need(all(row[k]==final[field][k] for k in ("data","rv")),"anchor")
        channel=s["public"]
        cond,=s["assessment"]["conditions"]
        op=channel["data"]["operational"]
        need(op in ("failed","applied") and channel["data"]==dict(current,operational=op),"channel")
        need(s["assessment"]["uid"]==current["assessmentUID"] and s["assessment"]["state"]=="REVOKED"
             and s["deployment"]["uid"]==current["workloadUID"] and s["deployment"]["desired"]==0
             and s["deployment"]["generation"]==s["deployment"]["observed"]>0
             and cond["type"]=="TRG31Applied" and cond["reason"]=="APIReconciliation"
             and cond["status"]==str(op=="applied")
             and cond["message"]=="generation="+current["generation"]+" operational="+op,"status")
        if stages and stages[-1]["operational"]=="applied":
            need(op=="applied","regression")
        stages.append(dict(i=pos,operational=op,read_start_ns=channel["before"][1]-origin,
                           read_end_ns=channel["after"][1]-origin))
    need(len(stages)>=5 and stages[0]["operational"]=="failed"
         and stages[-1]["operational"]=="applied" and
         run["snapshots"][-1]["public"]["rv"]==final["public"]["rv"],"end_version")
    return stages


def describe(*args):
    original=fresh.verify(*args)
    need(original["restart_test"]=="INCONCLUSIVE" and original["restart_reason"]=="scope-changed"
         and original["status"]=="ok" and original["replacement_test"]=="PASS","primary")
    # The strict reader reaches its first snapshot only after validating the
    # restart receipt, journal, socket identity, actual HTTP exchanges and fences.
    _,_,d,_=fresh.unpack(*args)
    run=d["restart32"]
    offsets=[]
    def point(p):
        t=fresh.base.point(p)
        offsets.extend((t-p[0],t-p[2]))
        return p
    stages=evolution(d,run)
    evidence=fresh.evidence(d,run,point)
    for s in run["snapshots"]:
        for v in s.values():
            point(v["before"])
            point(v["after"])
    need(max(offsets)-min(offsets)<=fresh.U,"drift")
    return dict(primary=original,descriptive_only=dict(stages=stages,
                renewed_requests=len(run["requests"]),**evidence))
