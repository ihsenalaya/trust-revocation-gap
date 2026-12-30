"""Audit only confirmed late completion intervals, from both private copies on stdin.

Classify the earliest measurable crossing, never claiming the cause of the
scheduler delay. 'grant' includes the operator reads before the rate gate.
"""
from pathlib import Path
import base64
import csv
import json
import sys


def classify(p, grants, budget):
    left=p["previous"]
    right=p["current"]
    tau=p["tau_ns"]
    gap=p["gap_ns"]
    earlier=left["dispatch_relative_ns"]
    later=right["dispatch_relative_ns"]
    dl,dh=later[0]-earlier[1],later[1]-earlier[0]
    ord1,g1=grants[left["dispatch"]]
    ord2,g2=grants[right["dispatch"]]
    ticks=ord2-ord1
    paced=ticks*((60*10**9+budget-1)//budget)
    difference=g2-g1
    http=gap-right["source_duration_ns"]+left["source_duration_ns"]
    if not (0<dl<=dh and difference>=paced>0 and gap>tau and http>0):
        raise ValueError("timing")
    if dl>tau:stage="dispatch"
    elif dh>tau:stage="dispatch_uncertain"
    elif difference>tau:stage="grant"
    elif http>tau:stage="http_start"
    else:stage="completion"
    return dict(priority=p["priority"],origin_edge=int(p["origin_edge"]),end_edge=int(p["end_edge"]),
        paired_schedule=int(p["matched"]),tau_ns=tau,delta_dispatch_lo_ns=dl,
        delta_dispatch_hi_ns=dh,delta_grant_ns=difference,grant_steps=ticks,
        cap_minimum_ns=paced,grant_slack_ns=difference-paced,delta_http_start_ns=http,
        delta_http_end_ns=gap,service_change_ns=gap-http,
        api_header_change_ns=right["api_headers_union_ns"]-left["api_headers_union_ns"],
        wait_after_due_ns=right["wait_ns"],earliest_over_tau=stage)


def analyze(version,block,attempt,digest,revision):
    if version not in ("b","c"):raise ValueError("version")
    base=Path(__file__).resolve().parent
    if version=="b":base=base.parent/"saturation"
    sys.path.insert(0,str(base))
    import tails
    import review
    if Path(review.__file__).parent!=base: raise ValueError("reader")
    a,b=[{k:base64.b64decode(v,validate=True) for k,v in copy.items()} for copy in json.load(sys.stdin)]
    full=tails.inspect(a,b,block,attempt,digest,revision)
    h=review.reader()
    h.read=lambda name:a[name]
    states=h.decode(a["result.json"])["attempts"]
    for s,details in zip(states,full["arms"]):
        if s["workers"]!=4:continue
        files=h.archive(s)
        log=h.lines(files["multi_log"])
        dispatch=[x for x in log if x["event"]=="trg31_multi_dispatch"]
        order={x["request_id"]:i for i,x in enumerate(dispatch,1)}
        seq=sorted((x["grant_elapsed_ns"],order[x["request_id"]]) for x in log if x["event"]=="trg31_multi_source")
        grants={d:(i,t) for i,(t,d) in enumerate(seq)}
        if not len(grants)==len(seq):raise ValueError("ambiguous multi-get")
        for position,p in enumerate(details["late"],1):
            yield dict(block=block,arm=s["arm"],interval=position,
                       **classify(p,grants,int(block[1:])),archive_sha256=details["archive_sha256"])


if __name__=="__main__":
    rows=list(analyze(sys.argv[1],sys.argv[2],int(sys.argv[3]),sys.argv[4],sys.argv[5]))
    if rows:
        wr=csv.DictWriter(sys.stdout,fieldnames=list(rows[0]),lineterminator="\n")
        wr.writeheader()
        wr.writerows(rows)
