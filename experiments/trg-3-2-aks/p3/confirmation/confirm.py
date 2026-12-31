"""Read-only, pinned reanalysis of two 80-target single-worker waves."""
import collections
import hashlib
import json
from pathlib import Path
import re
import types

HERE=Path(__file__).resolve().parent
PARENT=HERE.parent
S=1_000_000_000
EPS=5_000_000
PINS={
    "audit32.py":"e35fefae14725ca54d691dfc8ef3230763999ed6c0c97a8bb4105b19d60b80f5",
    "deadline.py":"381489076ee940628747b611887513cd31c305a219ce569fef63891077c224dd",
    "limit.py":"e4f94861b9faeb2008a9b457484cc64919b59852d2fb4386788b59bcdb8e7aa2",
}
MODULES={
    "wave.py":"809df861cd2ed1057c016a1f1cd41638030a098ba1fd951be9ecb00f9b3b4b29",
    "evaluate.py":"b5fb76619961200b8f1a65c5c8ee91c7e76844234ee835e4e087345e33858225",
    "dual.py":"6a8928191bab52741d8906ddf5a659d49daae544aad3f52ef7b20f275d5afffb",
    "retry_mount.py":"ce2efde7268e17f4b7db01d54584dc45dbf5548e15bf040c1dae90bebb0332c7",
}
CHANNEL="trg31-decision-"
CM="/api/v1/namespaces/trg31-hc-a/configmaps"


def need(ok,key):
    if not ok:
        raise ValueError(key)


def pin(name):
    x=(PARENT/name).read_bytes()
    need(hashlib.sha256(x).hexdigest()==PINS[name],"parent_drift")
    return x.decode()


def load(name,source,**kwargs):
    m=types.ModuleType(name)
    m.__file__=str(PARENT/name)
    m.__dict__.update(kwargs)
    exec(compile(source,name,"exec"),m.__dict__)
    return m


def _reader(aks_root,build):
    need(re.fullmatch("[0-9a-f]{64}",build["operator"]) and
         re.fullmatch("sha256:[0-9a-f]{64}",build["image"]),"build")
    need(hashlib.sha256((HERE/"mount.py").read_bytes()).hexdigest()==MODULES["retry_mount.py"],"mount")
    src=pin("audit32.py")
    for a,b in (
        ('"d32p3"','"d32p3r"'),("pg-{rank:","pr-{rank:"),("pg-(?:13|15|17|20)","pr-(?:15|17)"),
        ('POD+"/pg-"','POD+"/pr-"'),("rank in (13,15,17,20)","rank in (15,17)"),
        ('control="P3-32"','control="P3-32R"'),("AKS-3.2-P3-B-v1","AKS-3.2-P3-B-confirmation"),
        ("def reader(aks_root,operator_sha=BINARY,image_digest=IMAGE):",
         "BINARY,IMAGE=BUILD['operator'],BUILD['image']\nPINS.update(MODULES)\ndef reader(aks_root,operator_sha=BINARY,image_digest=IMAGE):")):
        need(a in src,"overlay_drift")
        src=src.replace(a,b)
    base=load("audit32.py",src,BUILD=build,MODULES=MODULES)
    return base.reader(aks_root)


def reader(aks_root):
    return _reader(aks_root,json.loads((HERE/"build.json").read_bytes()))


def schedule(op):
    starts={}
    ends={}
    prev={}
    retry=set()
    wait=[]
    for row in op:
        if row["event"] not in ("trg31_multi_dispatch","trg31_multi_end"):
            continue
        slot,req,attempt=row["slot"],row["request_id"],row["attempt"]
        need(type(slot) is int and 0<=slot<80 and type(attempt) is int and 1<=attempt<=4,"slot")
        if row["event"]=="trg31_multi_dispatch":
            need(req not in starts and row["inflight"]==1 and len(starts)==len(ends) and
                 type(row["retry_ready"]) is int and 0<=row["retry_ready"]<=80,"dispatch")
            if attempt==1:
                need(row["lane"]=="normal" and not row["retry_of"],"normal")
            else:
                parent=prev.get(slot)
                need(parent is not None and row["lane"]=="retry" and row["retry_ready"]>0
                     and row["retry_of"]==parent and ends[parent]["attempt"]+1==attempt
                     and ends[parent]["result"]!="ok" and not ends[parent]["exhausted"]
                     and ends[parent]["retry_ns"]==250_000_000*(2**(attempt-2))
                     and ends[parent]["clock"]["hi_ns"]<=row["clock"]["lo_ns"],"retry_lineage")
                retry.add(req)
                wait.append(row["wait_ns"])
            starts[req]=row
        else:
            need(req in starts and req not in ends and (starts[req]["slot"],starts[req]["attempt"])==(slot,attempt)
                 and starts[req]["clock"]["hi_ns"]<=row["clock"]["lo_ns"],"end")
            prev[slot]=req
            ends[req]=row
    need(starts and starts.keys()==ends.keys(),"dispatch_coverage")
    return starts,ends,dict(retry_dispatches=len(retry),retry_succeeded=sum(ends[k]["result"]=="ok" for k in retry),
                     exhausted=sum(x["exhausted"] for x in ends.values()),retry_max_wait_ns=max(wait,default=None))


def snapshots(out,rows,utc):
    # Reuse the exact UID, timing, LIST and binding checks on both views.
    limit=load("limit.py",pin("limit.py"))
    deadline=load("deadline.py",pin("deadline.py").replace("import limit\n",""),limit=limit)
    deadline.assess(out,rows,utc)
    check=[x for x in rows if x["kind"]=="confirmation32"]
    early=[x for x in rows if x["kind"]=="deadline32"][0]
    gate=[x for x in rows if x["kind"]=="barrier"][0]
    need(len(check)==1 and check[0]["start"][0]>=gate["end"][2]+59_700_000_000 and
         check[0]["seq"]>early["seq"] and check[0]["start"][0]>=early["end"][2],"late_list")
    late=load("deadline.py",pin("deadline.py").replace("import limit\n","").replace('"deadline32"','"confirmation32"'),limit=limit)
    second=late.assess(dict(out),rows,utc)
    out.update(list597_start_ns=second["early_read_start_ns"],list597_end_ns=second["early_read_end_ns"],
        list597_applied=second["early_channel_applied"],list597_unchanged=second["channel_unchanged_to_end"],
        list597_by_60=second["channel_confirmed_by_60"],list597_both_by_60=second["both_by_60_proven"])
    return out


def chronology(stamp):
    lo,t,hi=[stamp[k] for k in ("lo_ns","utc_ns","hi_ns")]
    need(all(type(v) is int and v>0 for v in (lo,t,hi)) and lo<=hi<=lo+EPS,"clock")
    return lo,t,hi


def transport(table,c):
    method=c["method"]
    need(method in ("POST","PUT") and type(c["confirmed"]) is bool,"write")
    path=CM if method=="POST" else CM+"/"+c["name"]
    lower=chronology(c["before"])[2]
    upper=chronology(c["after"])[0]
    need(lower<=upper and c["after"]["hi_ns"]<=chronology(c["clock"])[0],"write_clock")
    links=table[method,path]
    selected=[(i,x) for i,x in enumerate(links)
              if lower<=x["start_clock_mono_ns"]<=x["headers_clock_mono_ns"]<=upper]
    need(len(selected)==1,"write_http")
    i,row=selected[0]
    links.pop(i)
    if c["confirmed"]:
        need(c["code"]==row["code"]==(201 if method=="POST" else 200) and not row["failed"]
             and c["uid"] and c["rv"],"write_status")
    else:
        need(c["code"] in (0,row["code"]) and c["reason"] and c["data"] is None,"missing_failure")



def terminal_cancel(c, end, op, final, last_sample, latest_request, first):
    # A cancellation during shutdown may return from the client before RoundTrip.
    # It never adds an acknowledgement, or removes a transport row.
    need(c["confirmed"] is False and c["reason"]=="cancelled" and c["method"]=="PUT"
         and type(c["code"]) is int and c["code"]==0 and c["data"] is None
         and op[-2] is c and op[-1] is end and end["result"]=="cancelled"
         and chronology(c["before"])[0] > max(last_sample, latest_request)
         and c["before"]["utc_ns"] > first + 60*S + EPS
         and c["before"]["hi_ns"]<=c["after"]["lo_ns"] and c["after"]["hi_ns"]<=c["clock"]["lo_ns"]
         and c["uid"]==final["uid"] and c["rv"]==final["rv"], "unmatched_cancel")


def individual(m,out,files,clock,rows):
    op=m.lines(files,"operator.jsonl")
    starts,ends,queue=schedule(op)
    out.update(queue)
    renew=m.index([x for x in op if x["event"]=="trg31_multi_renew"],"request_id")
    ready,=[x for x in op if x["event"]=="trg31_multi_prepare" and x["phase"]=="ready"]
    tx=m.lines(files,"transport.jsonl")
    table=m._transport(tx)
    cancelled=0
    shots=[x for x in rows if x["kind"] in ("channels","deadline32","confirmation32")]
    need([x["kind"] for x in shots]==["channels","deadline32","confirmation32","channels"],"samples")
    initial=shots[0]["data"]
    final=shots[-1]["data"]
    t0={x["data"]["name"]:m.exact(x["data"]["signed"]["statement"]["issued_at"])
        for x in rows if x["kind"]=="revoke"}
    first=min(t0.values())
    need(set(t0)==set(initial)==set(final) and len(t0)==80 and out["workers"]==1,"wave")
    offsets=[(t-r,t-l) for l,t,r in clock["samples"]]
    stmts={(x["assessmentUID"],x["generation"],x["state"]) for x in op if x["event"]=="trg31_decision"}
    responses={}
    write_errors=0
    for c in (x for x in op if x["event"]=="trg31_multi_confirm"):
        slot,req=c["slot"],c["request_id"]
        key=f"pr-{out['rank']:02d}-{slot:02d}"
        name=CHANNEL+key
        need(key in initial and c["name"]==name,"confirm_target")
        source=starts.get(req,renew.get(req))
        finish=ends[req] if req in starts else ready
        need(source and source["slot"]==slot and source["clock"]["hi_ns"]<=c["before"]["lo_ns"] and
             c["clock"]["hi_ns"]<=finish["clock"]["lo_ns"],"confirm_owner")
        for field in ("before","after","clock"):
            lo,t,hi=chronology(c[field])
            offsets.append((t-hi,t-lo))
        if c.get("reason")=="cancelled" and c["code"]==0 and not table[c["method"],CM+"/"+name]:
            terminal_cancel(c,finish,op,final[key][name],shots[-1]["end"][2],
                            max(x["headers_clock_mono_ns"] for x in tx),first)
            cancelled+=1
        else:
            transport(table,c)
        if not c["confirmed"]:
            write_errors+=1
            continue
        target=initial[key][name]
        d=c["data"]
        need(c["uid"]==target["uid"] and all(d[k]==target["data"][k] for k in
             ("assessmentUID","workloadUID","image","backend")) and
             (d["assessmentUID"],int(d["generation"]),d["state"]) in stmts and
             d["operational"] in ("pending","failed","applied"),"confirm_subject")
        ident=(name,c["uid"],c["rv"])
        need(ident not in responses,"duplicate_version")
        responses[ident]=c
    need(max(h for _,h in offsets)-min(l for l,_ in offsets)<=EPS,"operator_clock")
    need(not any(vals for (method,path),vals in table.items() if method=="PUT" and
                 path.startswith(CM+"/"+CHANNEL)),"missing_confirm")
    # Match the exact version, not an earlier, faster "applied" state.
    links={}
    for x in shots:
        for key,pair in x["data"].items():
            name=CHANNEL+key
            snap=pair[name]
            c=responses.get((name,snap["uid"],snap["rv"]))
            need(c and c["data"]==snap["data"] and c["before"]["hi_ns"]<=x["end"][2],"unmatched_list")
            if x is shots[-1] and c["data"]["state"]=="REVOKED" and c["data"]["operational"]=="applied":
                need(c["after"]["utc_ns"]+EPS>=t0[key] and int(c["data"]["generation"])>
                     int(initial[key][name]["data"]["generation"]),"before_revocation")
                links[key]=c["after"]["utc_ns"]
    need(len(links)==out["final_channel_applied"],"channel_disagreement")
    out['cancelled_after_samples']=cancelled
    origin=min(t0.values())
    out["channel_times"]=[
        dict(slot=int(k.rsplit("-",1)[1]),source_ns=t0[k]-origin,
             confirmed_ns=links[k]-origin if k in links else None,
             elapsed_ns=links[k]-t0[k] if k in links else None,
             applied_by_60=k in links and links[k]-t0[k]+EPS<=60*S)
        for k in sorted(initial)]
    return report(out,links,t0,len(responses),write_errors)


def report(out,links,t0,n,writes_failed):
    bound=sum(t-t0[k]+EPS<=60*S for k,t in links.items())
    last=max(links.values())-min(t0.values()) if links else None
    combined=(out["convergence_complete"] and out["convergence_ns"] is not None and
        out["convergence_ns"]+EPS<=60*S and bound==out["size"] and last is not None and last+EPS<=60*S)
    out.update(individual_final_links=len(links),individual_by_60=bound,
        latest_confirmation_ns=last,individual_both_by_60=combined,
        confirmed_writes=n,unconfirmed_writes=writes_failed)
    return out


def timing(m,left,right,unit,attempt=1):
    """Call only with two distinct dictionaries of private bytes from both stores."""
    limit=load("limit.py",pin("limit.py"))
    out=limit.timing(m,left,right,unit,attempt)
    prefix=m.tag(out["rank"],attempt)
    def read(which,path):
        need(which in (0,1) and path.startswith(prefix),"copy")
        return (left,right)[which][path[len(prefix):]]
    files,clock=m._backup(read,out["rank"],attempt,out["result_sha256"])[5:]
    rows=m.lines(files,"samples.jsonl")
    snapshots(out,rows,m.exact)
    return individual(m,out,files,clock,rows)



PUBLIC=(
    "unit rank attempt size workers profile additional_primary_units status scientific_replay "
    "verified_backup cleanup_reported operator_sha256 image_digest result_sha256 raw_sha256 "
    "previous_sha256 valid_at_barrier min_margin_ns min_commit_margin_ns by_horizon "
    "first_ns convergence_ns stable api_gaps_per_wave cpu_seconds peak_rss queue_median_ns "
    "queue_max_ns final_channel_applied initial_201 initial_201_confirmed initial_201_applied_at_end "
    "initial_409 initial_409_applied_at_end resolved_conflict_calls unresolved_conflict_calls "
    "observed_replacements_on_recheck convergence_complete operations_fully_confirmed "
    "accepted_without_named_absence early_read_start_ns early_read_end_ns early_channel_applied "
    "channel_confirmed_by_60 both_by_60_proven list597_start_ns list597_end_ns "
    "list597_applied list597_unchanged list597_by_60 list597_both_by_60 individual_final_links "
    "individual_by_60 latest_confirmation_ns individual_both_by_60 retry_dispatches retry_succeeded "
    "exhausted retry_max_wait_ns confirmed_writes unconfirmed_writes cancelled_after_samples channel_read_start_ns "
    "channel_read_end_ns transport_requests"
).split()


def aggregate(out):
    """Allow-list only. Do not export an unreviewed archive or an unverified cleanup."""
    need(all(out[k] is True for k in ("verified_backup","scientific_replay","cleanup_reported"))
         and out["rank"] in (15,17) and out["size"]==80 and out["workers"]==1 and
         out["additional_primary_units"]==0 and out["status"] in ("ok","censored"),"publication")
    return {k:out[k] for k in PUBLIC}
