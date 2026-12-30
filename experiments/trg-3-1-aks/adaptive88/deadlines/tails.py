"""Descriptive decomposition after full HG replay. No raw identifiers in the output."""
import base64
from collections import defaultdict,Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import review
from layout import need


def classify(x):
    path=x["path"].split("?")[0].rstrip("/")
    if path.endswith("/configmaps/trustgap-fault-injection"):
        return "fault_selector"
    if path.endswith("/status"):
        return "status"
    return next((k for k in ("artifacttrustassessments","configmaps","deployments","pods","replicasets","events")
                 if k in path.split("/")),"other")


def duration(intervals,lo,hi):
    """Union length within [lo,hi). Do not add concurrent transport observations."""
    used=0
    edge=lo
    for a,b in sorted(intervals):
        if a>=hi:break
        used+=max(0,min(b,hi)-max(a,edge))
        edge=max(edge,b)
    return used


def inspect_arm(h,files,s,plan,who,stats):
    h.select_rank(plan["rank"])
    h.PAIR,h.WARMUP=plan["pair"]["pair_id"],plan["warmup_ms"]
    h.FIRST,h.LAST=s["first"],s["last"]
    h.BINARY=s["binary"]
    refs=dict(zip(h.SLOTS,plan["images"]))
    ctx=h.main_log(files,plan,s,refs,who)
    trace=h.lines(files["multi_log"])
    starts={x["request_id"]:x for x in trace if x["event"]=="trg31_multi_dispatch"}
    ends={x["request_id"]:x for x in trace if x["event"]=="trg31_multi_end"}
    bridge={x["collector_id"]:x for x in trace if x["event"]=="trg31_multi_source"}
    collectors={x["request_id"]:x for x in h.lines(files["collector"])}
    recon={v["request_id"]:collectors[k]["reconcile_id"] for k,v in bridge.items()}
    api=defaultdict(list)
    transport=h.lines(files["transport"])
    for row in transport:
        if row.get("reconcile_id"):api[row["reconcile_id"]].append(row)
    samples=h.decode(files["clock"])["samples"]
    # UTC timestamps at Queue.Take have no monotonic anchors in the trace.
    # Bound their conversion with the observed offset envelope on this host,
    # including the controller's clock samples. Do not equate this envelope
    # to a guarantee about an unobserved adjustment between samples.
    deltas=[(t-b,t-a) for a,t,b in samples]
    deltas.extend((e["clock"]["utc_ns"]-e["clock"]["hi_ns"],e["clock"]["utc_ns"]-e["clock"]["lo_ns"])
                  for e in trace)
    offlo=min(a for a,b in deltas)
    offhi=max(b for a,b in deltas)
    def anchor(k):
        x=starts[k]
        return x["start_ns"]-offhi,min(x["start_ns"]-offlo,x["clock"]["hi_ns"])
    jobs=list(starts)
    dispatch_id={k:i for i,k in enumerate(jobs,1)}
    by_slot=defaultdict(list)
    arrivals={}
    for read in h.lines(files["access"]):
        if read["route"]!="get":continue
        k=bridge[read["request_id"]]["request_id"]
        x=starts[k]
        slot=list(h.SLOTS)[x["slot"]]
        a,b=h.bounds(read)
        arrivals[k]=(a,b)
        first=read["start"]["utc_ns"]//h.S
        last=(read["end"]["utc_ns"]+200000000)//h.S
        state=read["record"]["statement"]["status"].upper()
        if any(ctx["evidence"][slot].get(t)==state for t in range(first,last+1)):
            by_slot[slot].append((b,k,a,read["request_id"]))
    origin,cut=ctx["origin"],ctx["cut"]

    def point(item):
        t,k,st,cid=item
        a,b=anchor(k)
        need(a<=b<=st,"dispatch-offset")
        op=collectors[cid]
        x=starts[k]
        segments=[]
        calls=[]
        for q in sorted(api[op["reconcile_id"]],key=lambda q:q["sequence"]):
            la,lb=q["start_clock_mono_ns"],q["headers_clock_mono_ns"]
            if a<=la<=lb<=st:
                segments.append((la,lb))
                calls.append([q["method"],classify(q),q["code"],la-origin,lb-la])
        used=duration(segments,a,st)
        return dict(dispatch=dispatch_id[k],attempt=x["attempt"],ready=x["ready"],
            dispatch_relative_ns=[a-origin,b-origin],dispatch_trace_relative_ns=[y-origin for y in h.multi_clock(x["clock"])],
            dispatch_to_get_ns=[st-b,st-a],source_duration_ns=t-st,completion_relative_ns=t-origin,
            wait_ns=x["wait_ns"],due_after_start_ns=ends[k]["due_ns"]-x["start_ns"],dispatch_to_collector_ns=[op["start_mono_ns"]-b,op["start_mono_ns"]-a],
            collector_to_source_ns=st-op["start_mono_ns"],api_headers_union_ns=used,
            pre_get_unexplained_ns=[st-b-used,st-a-used],api_calls=calls)

    def lineage_wait(k):
        if plan["workers"]!=1:return None  # serial attribution is not applicable
        w=starts[k]["wait_ns"]
        a,b=anchor(k)
        if not w:return dict(other_worker_busy_ns=[0,0],api_ns=[0,0],source_ns=[0,0],jobs=[])
        # Bound actual overlap of serialized reconcile intervals. A segment
        # shorter than the uncertainty may have zero guaranteed overlap.
        lower,upper,api_calls,reads,other=[],[],[],[],[]
        for j in jobs[:dispatch_id[k]-1]:
            x,y=anchor(j)
            length=ends[j]["duration_ns"]
            if y+length<=a-w or x>=b:continue
            lower.append((y,x+length))
            upper.append((x,y+length))
            calls=[]
            for req in api.get(recon.get(j),[]):
                st,en=req["start_clock_mono_ns"],req["headers_clock_mono_ns"]
                if st<b and en>a-w:
                    api_calls.append((st,en))
                    calls.append([req["method"],classify(req),req["code"],st-origin,en-st])
            if j in arrivals:reads.append(arrivals[j])
            other.append(dict(dispatch=dispatch_id[j],slot=list(h.SLOTS)[starts[j]["slot"]],
                       duration_ns=length,result=ends[j]["result"],
                       overlap_ns=[duration([(y,x+length)],b-w,a),min(w,duration([(x,y+length)],a-w,b))],
                       api_calls=calls))
        def overlap(seq):
            return [duration(seq,b-w,a),min(w,duration(seq,a-w,b))]
        busy=[duration(lower,b-w,a),min(w,duration(upper,a-w,b))]
        return dict(other_worker_busy_ns=busy,unexplained_wait_ns=[w-busy[1],w-busy[0]],
                    api_ns=overlap(api_calls),source_ns=overlap(reads),jobs=other)

    periods=stats["multi"]["timing"]["periods_ns"]
    tau=stats["multi"]["timing"]["tau_ns"]
    count=Counter()
    rows=[]
    for slot,v in by_slot.items():
        level=h.SLOTS[slot]
        v.sort()
        cohort=[x for x in v if x[0]<=origin][-1:]+[x for x in v if origin<x[0]<cut]+[x for x in v if x[0]>=cut][:1]
        for left,right in zip(cohort,cohort[1:]):
            t,k,st,_=left
            u,j,next_st,_=right
            if u-t<=tau:continue
            count[level]+=1
            prev,cur=point(left),point(right)
            period=periods[level]
            linked=(ends[k]["due_ns"]==starts[j]["due_ns"] and
                    ends[k]["due_ns"]-starts[k]["start_ns"]==period and
                    all(starts[q]["attempt"]==1 and ends[q]["result"]=="ok" and
                        ends[q]["source_calls"]==1 and ends[q]["source_bad_http"]==0 for q in (k,j)))
            def skipped(p):
                x,y=anchor(p)
                z=ends[p]
                return dict(dispatch=dispatch_id[p],dispatch_relative_ns=[x-origin,y-origin],
                    wait_ns=starts[p]["wait_ns"],ready=starts[p]["ready"],attempt=starts[p]["attempt"],
                    duration_ns=z["duration_ns"],result=z["result"],source_calls=z["source_calls"],
                    due_after_start_ns=z["due_ns"]-z["start_ns"],
                    source_read=p in arrivals,queue=lineage_wait(p))
            intervening=[skipped(p) for p in jobs[dispatch_id[k]:dispatch_id[j]-1] if starts[p]["slot"]==starts[k]["slot"]]
            excess=u-t-tau
            new_wait=cur["wait_ns"]
            a,b=prev["dispatch_to_get_ns"]
            c,d=cur["dispatch_to_get_ns"]
            source_delta=cur["source_duration_ns"]-prev["source_duration_ns"]
            remainder=excess-(period-tau)-new_wait-source_delta
            api_delta=cur["api_headers_union_ns"]-prev["api_headers_union_ns"]
            rows.append(dict(slot=slot,priority=level,gap_ns=u-t,tau_ns=tau,excess_ns=excess,
                        origin_edge=t<=origin,end_edge=u>=cut,matched=linked,
                        previous=prev,current=cur,queue=lineage_wait(j),intervening=intervening,
                        decomposition_ns=None if not linked else dict(period_minus_tau=period-tau,
                          wait=new_wait,pre_get_delta=[c-b,d-a],source_delta=source_delta,
                          of_pre_get_api_delta=api_delta,other_pre_get_delta=[c-b-api_delta,d-a-api_delta],
                          residual=[remainder-(d-a),remainder-(c-b)])))
    for level,x in stats["classes"].items():
        need(count[level]==x["over_tau"],"tail-count")
        by=[r for r in rows if r["priority"]==level]
        need(sum(r["matched"] for r in by)==stats["multi"]["timing"]["classes"][level]["late_breakdown"]["matched_late"],"tail-match")
    window=[x for x in transport if origin<=x["start_clock_mono_ns"]<cut]
    faulty=[x for x in window if x["failed"] or x["code"]>=400]
    expected=sum(x["method"]=="GET" and classify(x)=="fault_selector" and x["code"]==404 and not x["failed"] for x in faulty)
    other=Counter(str(x['code']) for x in faulty if not (x["method"]=="GET" and classify(x)=="fault_selector" and x["code"]==404 and not x["failed"]))
    need(len(window)==stats["overhead"]["kubernetes_total"] and len(faulty)==stats["overhead"]["kubernetes_error"],"api-count")
    return dict(api72=dict(total=len(window),get=sum(x["method"]=="GET" for x in window),errors=len(faulty),expected_fault_selector_404=expected,other_errors=len(faulty)-expected,other_by_status=dict(other)),arm=s["arm"],uid=s["uid"],archive_sha256=stats["archive_sha256"],offset_span_ns=offhi-offlo,
                classes={k:{field:v[field] for field in ("over_tau","gaps","right_missing","max_gap_ns")} for k,v in stats["classes"].items()},
                late=rows)


def inspect(a,b,block,attempt,digest,revision):
    report=review.verify(a,b,block,attempt,digest,revision)
    h=review.reader()
    h.read=lambda name:a[name]
    op=h.decode(a["opening.json"])
    arms=[]
    for item,s,public in zip(op["configuration"]["items"],h.decode(a["result.json"])["attempts"],report["arms"]):
        files=h.archive(s)
        plan=h.decode(a[s["attempt"]+"/plan.json"])
        arms.append(inspect_arm(h,files,dict(s,first=item["first"],last=item["last"],binary=item["binary"]),plan,op["identity"],public))
    return dict(run=report["run"],result_sha256=report["result_sha256"],source_pair=report["source_pair"],
        header_fields=["method","resource","http_status","start_relative_ns","until_headers_ns"],arms=arms)


if __name__=="__main__":
    a,b=[{k:base64.b64decode(v,validate=True) for k,v in copy.items()} for copy in json.load(sys.stdin)]
    print(json.dumps(inspect(a,b,sys.argv[1],int(sys.argv[2]),sys.argv[3],sys.argv[4]),sort_keys=True,allow_nan=False))
