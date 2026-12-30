"""Audit successful reconciliations without a source call, including on-time intervals.

A short requeue is a branch witness only for the pinned A88B binary. Absence of
such an event does not validate the correction. Requires full dual replay first.
"""
import base64
import collections
import json
from pathlib import Path
import re
import sys


def require(x,why):
    if not x:
        raise ValueError(why)


def gate(h,old,period,lo,hi):
    if not isinstance(old,str) or not re.fullmatch(r".*(?:Z|\+00:00)",old):
        return None
    target=h.utc(old)+period
    require(hi>=lo,"check time bracket")
    return [target-hi,target-lo]


def audit(h,files,plan,arm):
    h.select_rank(plan["rank"])
    names=list(h.SLOTS)
    log=h.lines(files["p5"])
    origin=h.bounds(next(i for i in log if i["name"]=="metrics"))[1]
    cut=origin+72*h.S
    saved={}
    for obs in log:
        if obs["name"]!="assessments":
            continue
        for row in obs["result"]:
            if row[8]:
                k=(row[0],row[1],row[2])
                require(saved.setdefault(k,row[8])==row[8],"cache-drift")
    api=collections.defaultdict(list)
    for x in h.lines(files["transport"]):
        if x.get("reconcile_id"):
            api[x["reconcile_id"]].append(x)
    status=h.lines(files["status"])
    clock=h.decode(files["clock"])["samples"]
    trace=h.lines(files["multi_log"])
    starts=[x for x in trace if x["event"]=="trg31_multi_dispatch"]
    ends={x["request_id"]:x for x in trace if x["event"]=="trg31_multi_end"}
    bridge={x["collector_id"]:x["request_id"] for x in trace if x["event"]=="trg31_multi_source"}
    reads={bridge[x["request_id"]]:h.bounds(x)[1] for x in h.lines(files["access"]) if x["route"]=="get"}
    offsets=[(t-b,t-a) for a,t,b in clock]+[(x["clock"]["utc_ns"]-x["clock"]["hi_ns"],
                                              x["clock"]["utc_ns"]-x["clock"]["lo_ns"]) for x in trace]
    low=min(a for a,b in offsets)
    high=max(b for a,b in offsets)
    timing=arm["multi"]["timing"]
    out=[]
    within=0
    for i,x in enumerate(starts):
        time=x["clock"]["lo_ns"]
        in_window=origin<=time<cut
        within+=int(in_window)
        name=names[x["slot"]]
        z=ends[x["request_id"]]
        if z["source_calls"] or z["result"]!="ok":
            continue
        end=z["clock"]["hi_ns"]
        retry=z["due_ns"]-z["start_ns"]
        prev=next((r for r in reversed(starts[:i]) if r["slot"]==x["slot"]),None)
        nxt=next((r for r in starts[i+1:] if r["slot"]==x["slot"]),None)
        a=reads.get(prev["request_id"]) if prev else None
        b=reads.get(nxt["request_id"]) if nxt else None
        gap=b-a if a is not None and b is not None else None
        link=nxt is not None and z["due_ns"]==nxt["due_ns"]
        subset=[s for s in status if time<=s["mono_ns"]<=end and s["name"]==h.ATA_PREFIX+name]
        requests=[s for s in subset if s["phase"]=="request"]
        responses=[s for s in subset if s["phase"]=="response"]
        typed=False
        residual=None
        if len(requests)==len(responses)==1:
            req=requests[0]
            rsp=responses[0]
            calls=sorted(api[req["reconcile_id"]],key=lambda q:q["sequence"])
            typed=(req["reconcile_id"]==rsp["reconcile_id"] and req["uid"]==rsp["uid"] and
                req["resource_version"]!=rsp["resource_version"] and not req["failed"] and not rsp["failed"] and
                [q["method"] for q in calls]==["GET","GET","PUT"] and
                all(not q["failed"] and 200<=q["code"]<300 and time<=q["start_clock_mono_ns"]<=q["headers_clock_mono_ns"]<=end
                    for q in calls) and
                all(q["path"].split("?")[0].endswith(s) for q,s in zip(calls,
                    ["/artifacttrustassessments/"+req["name"],"/deployments/p5-"+name,
                     "/artifacttrustassessments/"+req["name"]+"/status"])))
            if typed:
                old=saved.get((name,req["uid"],req["resource_version"]))
                period=timing["periods_ns"][x["class"]]
                residual=gate(h,old,period,calls[0]["headers_clock_mono_ns"]+low,calls[1]["start_clock_mono_ns"]+high)
        short=0<retry<h.S
        out.append(dict(dispatch=i+1,slot=name,priority=x["class"],in_window=in_window,
            start_relative_ns=time-origin,attempt=x["attempt"],wait_ns=x["wait_ns"],duration_ns=z["duration_ns"],
            cache_path_confirmed=typed,remaining_ns=residual,requeue_after_start_ns=retry,
            one_second=retry==h.S,short=short,window_change_witness=typed and short and arm["arm"]=="A88B",
            next_due_linked=link,next_wait_ns=nxt["wait_ns"] if link else None,
            adjacent_source_gap_ns=gap,above_tau=None if gap is None else gap>timing["tau_ns"],
            straddles_origin=None if gap is None else a<=origin<b))
    require(within==arm["multi"]["dispatches_in_window"],"dispatch-window")
    return dict(arm=arm["arm"],uid=arm["uid"],archive_sha256=arm["archive_sha256"],
        dispatches72=within,dispatches_full_trace=len(starts),no_get72=sum(x["in_window"] for x in out),
        no_get_full_trace=len(out),cache_path72=sum(x["in_window"] and x["cache_path_confirmed"] for x in out),
        one_second72=sum(x["in_window"] and x["one_second"] for x in out),
        short72=sum(x["in_window"] and x["short"] for x in out),
        window_change_witness72=sum(x["in_window"] and x["window_change_witness"] for x in out),
        no_get=out)


def replay(review,a,b,block,attempt,digest,revision):
    r=review.verify(a,b,block,attempt,digest,revision)
    h=review.reader()
    h.read=lambda name:a[name]
    attempts=h.decode(a["result.json"])["attempts"]
    return dict(run=r["run"],result_sha256=r["result_sha256"],arms=[
        audit(h,h.archive(s),h.decode(a[s["attempt"]+"/plan.json"]),arm)
        for s,arm in zip(attempts,r["arms"],strict=True)])


if __name__=="__main__":
    root=Path(__file__).resolve().parent
    if sys.argv[-1]=="--previous":
        sys.argv.pop()
        root=root.parent/"aks"
    sys.path.insert(0,str(root))
    import review
    a,b=[{k:base64.b64decode(v,validate=True) for k,v in copy.items()} for copy in json.load(sys.stdin)]
    print(json.dumps(replay(review,a,b,sys.argv[1],int(sys.argv[2]),sys.argv[3],sys.argv[4]),sort_keys=True,allow_nan=False))
