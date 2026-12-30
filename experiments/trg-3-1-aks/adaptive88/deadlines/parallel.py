"""Audit one or four in-flight reconciliations, the shared source gate and the wire receipts."""
from collections import Counter
import re
from statistics import median
from layout import need

S=10**9


def quota(times,limit,width):
    # Half-open windows. The maximum occurs at an arrival, including ties.
    q=sorted(times)
    left=peak=0
    for i,t in enumerate(q):
        while t-q[left]>=width:left+=1
        peak=max(peak,i-left+1)
    need(peak<=limit,"quota")
    return peak


def traffic(rows,budget,origin,cut):
    need(budget in (120,180) and cut-origin==72*S and rows,"traffic scope")
    floor=(60*S+budget-1)//budget
    marks=sorted(x[0] for x in rows)
    need(marks[0]>=floor and all(b-a>=floor for a,b in zip(marks,marks[1:])),"grant-rate")
    def peaks(k):
        x=[r[k] for r in rows]
        return quota(x,budget,60*S),quota(x,budget*6//5,72*S)
    a,b=peaks(1)
    c,d=peaks(2)
    arrival,active,peak=0,0,0
    overlap=[]
    for _,_,st,en in rows:
        need(st<en,"get-bounds")
        arrival+=int(origin<=st<cut)
        if st<cut and en>origin:
            overlap.extend([(max(st,origin),1),(min(en,cut),-1)])
    for _,dv in sorted(overlap):
        active+=dv
        peak=max(peak,active)
    need(active==0 and 0<arrival<=budget*6//5,"count")
    return dict(grants=len(rows),min_grant_spacing_ns=min((v-u for u,v in zip(marks,marks[1:])),default=None),
        cap_spacing_ns=floor,peak_attempts_60s=a,peak_attempts_72s=b,peak_arrivals_60s=c,peak_arrivals_72s=d,
        arrivals_72s=arrival,peak_source_active_72s=peak)


def audit(h,files,state,plan,ctx,refs,ops,reads):
    workers=plan["workers"]
    need(workers in (1,4) and state["workers"]==workers and state["strategy"]=="Adaptive","workers")
    targets=[dict(namespace=state["namespace"],assessment=h.ATA_PREFIX+slot,workload="p5-"+slot,
                  image=refs[slot],criticality=h.SLOTS[slot],degradedSeconds=1080//h.BUDGET,untrustedSeconds=120)
             for slot in h.SLOTS]
    inventory=dict(version=1,mode="native",action="audit",strategy="Adaptive",tauSeconds=h.tau_s("Adaptive"),
                   budgetPerMinute=h.BUDGET,kubeQPS=20,kubeBurst=30,targets=targets)
    pin=h.sha(files["inventory"])
    need(h.pack(inventory)==files["inventory"] and pin==state["inventory_sha256"],"inventory")
    rows=h.lines(files["multi_log"])
    counts=dict.fromkeys(("start","dispatch","audit","end","source"),0)
    session=rows[0]["session"]
    need(re.fullmatch("[a-f0-9]{32}",session),"session")
    expected=dict(event="trg31_multi_start",clock=rows[0]["clock"],session=session,plan_sha256=pin,
                  targets=12,action="audit",backend="B",mode="native",strategy="Adaptive",concurrency=workers,
                  budget_per_minute=h.BUDGET)
    need(h.exact(rows[0],expected),"start")
    by_id={o["request_id"]:o for o in ops}
    arrivals={x["request_id"]:x for x in reads}
    need(len(by_id)==len(ops) and len(arrivals)==len(reads),"duplicate")
    consumed=set()
    active={}
    waiting=[]
    by_slot=Counter()
    outcomes=Counter()
    scheduled=set()
    last=ctx["prepared"]
    delivered=peak=0
    origin,cut=ctx["origin"],ctx["cut"]
    observations=[]
    for i,x in enumerate(rows):
        tag=x["event"].removeprefix("trg31_multi_")
        need(tag in counts and x["event"]=="trg31_multi_"+tag,"event")
        counts[tag]+=1
        left,right=h.multi_clock(x["clock"])
        need(last<=left<=right<=state["ended"][0],"emission-order")
        last=right
        if tag=="start":
            need(i==0,"duplicate-start")
            continue
        slot=x["slot"]
        need(h.uint(slot) and slot<12,"slot")
        target=targets[slot]
        if tag=="dispatch":
            need(slot not in active and len(active)<workers and x["session"]==session
                and x["class"]==target["criticality"],"reservation")
            need(x["request_id"]==f"{session}-{slot:02d}-{counts['dispatch']}","dispatch-id")
            need(h.uint(x["wait_ns"]) and h.uint(x["attempt"],1) and h.uint(x["ready"],1)
                 and x["inflight"]==len(active)+1,"dispatch-count")
            scheduled.add(slot)
            active[slot]=dict(start=x,calls=0,bad=0)
            if origin<=left<cut:
                waiting.append(x["wait_ns"])
                peak=max(peak,len(active))
            continue
        need(slot in active,"unknown-job")
        job=active[slot]
        if tag=="audit":
            need(type(x["type"]) is str and type(x["reason"]) is str,"audit")
            continue
        act=job["start"]
        need(act["request_id"]==x["request_id"],"request-id")
        if tag=="source":
            rid=x["collector_id"]
            need(rid in by_id and rid not in consumed and rid in arrivals,"collector-id")
            consumed.add(rid)
            op=by_id[rid]
            get=arrivals[rid]
            need(op["artifact_ref"]==target["image"]==get["subject"],"binding")
            a,b=h.multi_clock(x["increment"])
            c,d=h.multi_clock(x["start"])
            e,f=h.multi_clock(x["end_headers"])
            need(op["increment_done_mono_ns"]<=a<=b<=c<=d<=e<=f<=left<=right<=op["end_mono_ns"],"source-times")
            need(type(x["transport_ok"]) is bool and h.uint(x["code"]) and h.uint(x["grant_elapsed_ns"],1),"transport")
            by_slot[slot]+=1
            need(x["call"]==by_slot[slot],"source-order")
            job["calls"]+=1
            job["bad"]+=int(not x["transport_ok"] or x["code"]!=200)
            delivered+=int(origin<=c<cut)
            st,en=h.bounds(get)
            need(d<=st<=f,"source-start")
            observations.append((x["grant_elapsed_ns"],c,st,en))
        else:
            need(tag=="end" and x["session"]==session and x["class"]==target["criticality"],"end-id")
            need(x["start_ns"]==act["start_ns"] and x["attempt"]==act["attempt"] and
                 x["source_calls"]==job["calls"] and x["source_bad_http"]==job["bad"] and h.uint(x["duration_ns"]),"end")
            need(x["result"] in ("ok","409","429","503","404","timeout","cancelled","rejected"),"outcome")
            outcomes[x["result"]]+=1
            del active[slot]
    need(not active and len(scheduled)==12 and h.exact(counts,state["multi_counts"]),"complete")
    need(all(o["failed"] or rid in consumed for rid,o in by_id.items()) and consumed==set(arrivals),"operation")
    loads=traffic(observations,h.BUDGET,origin,cut)
    need(loads["cap_spacing_ns"]==plan["min_spacing_ns"] and 1<=peak<=workers,"cap")
    return dict(backend="B",mode="native",action="audit",inventory_sha256=pin,
                timing=h.timing(rows,ops,reads,ctx,"Adaptive",True),workers=workers,traffic=loads,peak_jobs_72s=peak,
                records=counts,dispatch_results=dict(outcomes),bound_collectors=len(consumed),
                starts_in_window=delivered,dispatches_in_window=len(waiting),
                wait_median_ns=median(waiting) if waiting else None,max_wait_ns=max(waiting,default=None))


def calendar(rows,classes):
    """Independently recover the slot and the per-class rotation from actual starts."""
    keys={"High":[],"Medium":[],"Low":[]}
    for i,k in enumerate(classes):
        keys[k].append(i)
    need(all(len(v)==4 for v in keys.values()),"calendar-classes")
    order="MMLMHLHMHLHMLHMHLMHLMHMLHHLH"
    previous=Counter()
    assigned=0
    for row in rows:
        if row["event"]!="trg31_multi_dispatch":
            continue
        k={"H":"High","M":"Medium","L":"Low"}[order[assigned%28]]
        need(row["class"]==k and row["slot"]==keys[k][previous[k]%4],"calendar-rotation")
        previous[k]+=1
        assigned+=1
    need(assigned and min(previous.values())>=4 and len(previous)==3,"calendar-starts")
