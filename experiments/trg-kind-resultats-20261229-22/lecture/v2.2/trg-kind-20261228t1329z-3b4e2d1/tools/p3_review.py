"""Independent, offline reconstruction of the initial P3 study on kind.

Does not import the archived experiment or rely on published wave summaries.
All comparisons to the historical derived files are made after reconstruction.
"""
from pathlib import Path
import argparse
import base64
import csv
from collections import Counter, defaultdict
from datetime import datetime
import gzip
import hashlib
import io
import json
import math
import random
import re
from statistics import median, mean

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "baseline"
NS = 10**9
GAP = 750_000_000
HZ = (5,10,30,60)
SIZES = (10,20,40,80)
CONC = (1,2,4,8)
SEED = 20261227


def check(ok, why):
    if not ok:
        raise ValueError(why)


def single(items):
    [item] = items
    return item


def read(path):
    check(SRC in path.parents and path.resolve()==path, "outside archived material")
    return path.read_bytes()


def lines(path):
    buf = read(path)
    if path.suffix==".gz":
        buf = gzip.decompress(buf)
    return [json.loads(x) for x in buf.splitlines()]


def fmt(x):
    return json.dumps(x, separators=(",",":"), allow_nan=False, ensure_ascii=False)


def csv_write(out,name,rows):
    path = out / ("p3-"+name+".csv")
    check(path.resolve()==path, "linked output")
    with path.open("w",encoding="utf-8",newline="") as f:
        writer=csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k:fmt(v) if isinstance(v,(list,dict)) else v for k,v in row.items()})


def utc_ns(text):
    dt=datetime.fromisoformat(text.replace("Z","+00:00"))
    check(dt.utcoffset() is not None, "UTC missing")
    return int(dt.timestamp())*NS+dt.microsecond*1000


def mono(x,side="end"):
    return x[side]["mono_ns"]


def wall(x,side="end"):
    return x[side]["utc_ns"]


def registry():
    records=lines(SRC/"logs/attempts.jsonl")
    studies=[r for r in records if r["tag"]=="start" and r["stage"]=="main"]
    p10=read(SRC/"inventory/protocol-v1.0.yaml")
    p11=read(SRC/"protocol.yaml")
    h10,h11=[hashlib.sha256(x).hexdigest() for x in (p10,p11)]
    protocol=json.loads(p11)
    check(protocol["P3"]["horizons_s"]==list(HZ) and protocol["P3"]["follow_s"]==3 and
          protocol["P3"]["blocks"]==10 and protocol["seed"]==SEED,"protocol changed")
    old=read(SRC/"inventory/main-v1.0.json")
    amendment=protocol["amendment"]
    check(h10==amendment["previous_sha256"] and json.loads(p10)["main"]==protocol["main"] and
          hashlib.sha256(old).hexdigest()==amendment["registry_sha256"] and
          [r["attempt"] for r in studies[:amendment["main_attempts_before"]]]==json.loads(old),
          "unexpected protocol version")
    plan={r["id"]:r for r in protocol["main"] if r["exp"]=="p3"}
    check(len(plan)==160 and len({(r["block"],r["size"],r["workers"]) for r in plan.values()})==160,
          "planning matrix changed")
    statuses={}
    for r in records:
        if r["tag"]=="end" and r.get("stage")=="main" and r["plan"]["exp"]=="p3":
            check(r["attempt"] not in statuses and r["status"] in ("ok","invalid"), "terminal status")
            statuses[r["attempt"]]=r["status"]
    ids=defaultdict(list)
    for r in lines(SRC/"logs/identities.jsonl"):
        ids[r["attempt"]].append(r)
    original_ids=set(json.loads(old))
    previous={}
    for r in studies:
        if r["plan"]["exp"]!="p3":
            continue
        key,trial=r["attempt"],r["trial"]
        check(re.fullmatch("main-p3-[a-z0-9-]+",key) and r["plan"]==plan[trial] and
              key in statuses and r.get("retry_of")==previous.get(trial) and
              r["protocol"]==(h10 if key in original_ids else h11),
              "identity, amendment or retry chain")
        entry=dict(trial=trial,attempt=key,version="1.0" if r["protocol"]==h10 else "1.1",
                   block=r["plan"]["block"],size=r["plan"]["size"],workers=r["plan"]["workers"],
                   first=trial not in previous,status=statuses.pop(key),retry_of=previous.get(trial))
        previous[trial]=key
        yield entry,r,ids[key]
    check(not statuses and len(previous)==78,"missing first attempts")


def validate_sequence(xs):
    check(len({r["event_id"] for r in xs})==len(xs) and
          all(r["seq"]==i and mono(r)>=mono(r,"start") and wall(r)>=wall(r,"start")
              for i,r in enumerate(xs,1)), "duplicate, out-of-order or reversed observation")


def sources(folder,refs,marker,raw):
    key=read(folder/"source/public.raw")
    public=Ed25519PublicKey.from_public_bytes(key)
    issued={}
    for row in lines(folder/"source/evidence_log.jsonl"):
        payload=base64.b64decode(row["payload_b64"],validate=True)
        public.verify(base64.b64decode(row["signature_b64"],validate=True), payload)
        record=json.loads(payload)
        sub,v=record["subject"],record["version"]
        check(record==row["statement"] and row["payload_sha256"]==hashlib.sha256(payload).hexdigest()
              and base64.b64decode(row["signing_key_b64"])==key and
              (v,record["status"]) in ((1,"trusted"),(2,"revoked")) and
              (sub,v) not in issued,"issued evidence mismatch")
        issued[sub,v]=row
    check(set(issued)=={(ref,v) for ref in refs.values() for v in (1,2)}, "issued denominator")
    access=lines(folder/"source/access.jsonl")
    validate_sequence(access)
    groups=defaultdict(list)
    for row in access:
        record=row["record"]
        sub,v=row["subject"],record["statement"]["version"]
        check(row["attempt"]==folder.name and row["host"]==marker["host"] and
              row["campaign"]==marker["campaign"] and row["status"]=="OK" and
              row["http_code"]==200 and row["returncode"]==0 and
              (row["method"],row["route"]) in (("GET","get"),("POST","revoke")) and
              all(record[k]==val for k,val in issued[sub,v].items()),
              "request does not match signed material")
        groups[sub,row["method"],v].append(row)
    result={}
    triggers={x["result"]["event"]["slot"]:x for x in raw if x["name"]=="revoke"}
    check(len(triggers)==len(refs)==sum(x["method"]=="POST" for x in access)
          ==sum(x["name"]=="revoke" for x in raw),"POST population")
    for slot,ref in refs.items():
        check(any(mono(r)<=mono(marker) for r in groups[ref,"GET",1]),"v1 not seen")
        post=single(groups[ref,"POST",2])
        call=triggers[slot]
        change=post["record"]
        t0=utc_ns(change["statement"]["issued_at"])
        committed=utc_ns(change["server_committed_at"])
        check(call["result"]["issued_at"]==change["statement"]["issued_at"] and
              call["result"]["server_committed_at"]==change["server_committed_at"] and
              mono(marker)<=mono(call,"start")<=mono(post,"start") and
              wall(post,"start")-1000<=t0<=committed<=wall(post)+1000,
              "revocation timing")
        first=min(groups[ref,"GET",2],key=mono,default=None)
        result[slot]=(post,t0,committed,first)
    return result


def absences(polls,present):
    """Split observations into disjoint negative runs, tracking the cause of each end."""
    check(len(polls)==len(present) and polls, "sample denominator")
    runs=[]
    previous=None
    current=None
    gaps=returns=0
    for p,seen in zip(polls,present,strict=True):
        check(mono(p)>=mono(p,"start") and (previous is None or mono(p)>previous),
              "backwards sample")
        lost=previous is not None and mono(p)-previous>GAP
        previous=mono(p)
        failed=p.get("status")!="OK" or p.get("returncode")!=0 or p.get("code")!=200 or seen is None
        if lost or failed:
            gaps+=1
            if current:
                current["stop"]="unknown" if failed else "gap"
                current=None
            if failed:
                continue
        if seen:
            if current:
                returns+=1
                current["stop"]="return"
                current=None
        elif current is None:
            current=dict(first=p,confirmation=None,stop="end")
            runs.append(current)
        elif current["confirmation"] is None and mono(p,"start")-mono(current["first"])>=NS:
            current["confirmation"]=p
    first=next((x for x in runs if x["confirmation"]),None)
    return first,current,gaps,returns


def follow(last,anchor):
    """Both ends of a sample relative to the last completed criterion, in each domain."""
    return dict(utc_start_s=(wall(last,"start")-wall(anchor))/NS,
                utc_end_s=(wall(last)-wall(anchor))/NS,
                mono_start_s=(mono(last,"start")-mono(anchor))/NS,
                mono_end_s=(mono(last)-mono(anchor))/NS)


def action(x):
    return x["state"]=="REVOKED" and x["action"]=="evict"


def scaled(x):
    return x["desired"]==0 and x["marker"]=="true"


def identities(plan,pre,streams,marker,images):
    refs=plan["refs"]
    n=len(refs)
    check(plan["stable_s"]==1 and plan["gap_ns"]==GAP and plan["follow_s"]==3 and
          plan["poll_s"]==.25 and plan["horizon_s"]==list(HZ) and
          n==marker["result"]["size"]==marker["size"] and
          set(refs)=={f"d{i:03}" for i in range(n)} and
          len({s.split("@")[-1] for s in refs.values()})==n, "P3 protocol drift")
    init={p["slot"]:p for p in pre["pods"]}
    check(len(init)==len(pre["pods"])==n and set(init)==set(refs)
          and len({p["uid"] for p in init.values()})==n and
          len({p["containers"][0]["id"] for p in init.values()})==n and
          sorted(Counter(p["node"] for p in init.values()).values())==[n//2,n//2],
          "invalid initial Pod population")
    for slot,p in init.items():
        c=single(p["containers"])
        check(p["phase"]=="Running" and not p["deletion"] and c["ready"] and c["running"] and
              c["id"] and c["restarts"]==0 and p["node"]==plan["placements"][slot], "not ready")
    for name in ("assessments","deployments"):
        before=pre[name]
        check(set(before)==set(refs) and len({x["uid"] for x in before.values()})==n,
              "incomplete initial scope")
        for r in streams[name]:
            check(set(r["result"])==set(refs) and
                  all(r["result"][s]["uid"]==before[s]["uid"] for s in refs), "object drift")
    check(all(x["state"]=="TRUSTED" and not x["action"] for x in pre["assessments"].values())
          and all(x["desired"]==1 and not x["marker"] for x in pre["deployments"].values()), "baseline")
    slots={}
    for data in [pre["pods"]]+[row["result"] for row in streams["pods"]]:
        check(len(data)==len({p["uid"] for p in data}), "duplicate Pod")
        for p in data:
            s=p["slot"]
            check(s==slots.setdefault(p["uid"],s) and p["ref"]==refs[s] and
                  p["node"] in (None,plan["placements"][s]) and p["campaign"]==marker["campaign"]
                  and p["namespace"]==marker["namespace"], "foreign Pod")
            for c in p["containers"]:
                if c["running"]:
                    check(c["id"] and c["imageID"].split("@")[-1].split("://")[-1] in images[refs[s]],
                          "runtime image not in inventory")
    return init

def metrics(samples,registration,entry):
    check([x["position"] for x in registration]==(["start","end"] if entry["status"]=="ok" else ["start"])
          and len({r["result"]["operator_identity"] for r in samples} | {r["identity"] for r in registration})==1
          and registration[0]["mono_ns"]<=mono(samples[0],"start") and
          (entry["status"]!="ok" or registration[-1]["mono_ns"]>=mono(samples[-1])),
          "operator identity")
    def values(name,phase=None):
        def selected(k):
            return k.split("{")[0]==name and (phase is None or 'phase="'+phase+'"' in k)
        return [sum(matches) if (matches:=[v for k,v in x["result"].items() if selected(k)]) else None
                for x in samples]
    def delta(name,phase=None):
        xs=values(name,phase)
        if xs[0] is None or xs[-1] is None:
            return None
        check(all(a is not None and b is not None and 0<=a<=b for a,b in zip(xs,xs[1:])),
              "counter reset or missing observation")
        return xs[-1]-xs[0]
    def duration(name,phase=None):
        total=delta(name+"_sum",phase)
        n=delta(name+"_count",phase)
        return total,n,total/n if n and total is not None else None
    qs,qn,q=duration("workqueue_queue_duration_seconds")
    ws,wn,w=duration("workqueue_work_duration_seconds")
    check(set(values("controller_runtime_max_concurrent_reconciles"))=={entry["workers"]} and
          q is not None and w is not None,"concurrency or queue metrics")
    return dict(queue_total_s=qs,queue_count=qn,queue_mean_s=q,work_total_s=ws,work_count=wn,
                work_mean_s=w,queue_minus_work_s=q-w,queue_depth_peak=max(values("workqueue_depth")),
                workqueue_requeues=delta("workqueue_retries_total"),
                reconcile_errors=delta("controller_runtime_reconcile_errors_total"),
                client_wait_s=delta("rest_client_rate_limiter_duration_seconds_sum"),
                controller_cpu_s=delta("process_cpu_seconds_total"),
                controller_rss_peak_bytes=max(values("process_resident_memory_bytes")),
                collector_mean_s=duration("trustgap_reconcile_phase_duration_seconds","collector")[2],
                status_update_mean_s=duration("trustgap_reconcile_phase_duration_seconds","status_update")[2],
                operator_end_attested=registration[-1]["position"]=="end",
                metrics_span_s=(mono(samples[-1])-mono(samples[0]))/NS)


def usage(folder,raw,marker):
    rows=lines(folder/"p3-usage.jsonl")
    groups=defaultdict(list)
    accepted={}
    for r in rows:
        check(r["attempt_id"]==folder.name and r["only_cpu_and_memory"] and
              mono(r)>=mono(r,"start"),"kubelet identity")
        groups[r["sample_id"]].append(r)
        if r["status"]=="OK":
            check(r["returncode"]==0 and r["result"]["name"]==r["node"], "invalid node sample")
            accepted[r["event_id"]]=r
        else:
            check(r["status"]=="UNKNOWN" and r["result"] is None, "invalid node failure")
    for group in groups.values():
        check(1<=len(group)<=3 and [x["retry"] for x in group]==list(range(len(group))) and
              all(x["status"]=="UNKNOWN" for x in group[:-1]), "kubelet retry sequence")
    entries=[r["result"] for r in raw if r["name"]=="usage" and r["status"]=="OK"]
    check(len(entries)==len(accepted) and all(accepted[x["usage_event"]]["result"]==
          {k:v for k,v in x.items() if k not in ("usage_event","retry")} for x in entries),
          "kubelet journal discrepancy")
    data=[r["result"] for r in raw if r["name"]=="usage" and r["seq"]>marker["seq"] and r["status"]=="OK"]
    return dict(stats_reads=len(rows),stats_unknown=len(rows)-len(accepted),
                slow_stats=sum(mono(r)-mono(r,"start")>8*NS for r in rows),
                node_peak_usage_nanocores=max((x["cpu"]["usageNanoCores"] for x in data),default=None),
                node_min_available_bytes=min((x["memory"]["availableBytes"] for x in data),default=None))


def transport(entry,marker,final):
    rows=lines(SRC/"logs"/(entry["attempt"]+"-transport.jsonl"))
    seq=[x["sequence"] for x in rows]
    check(len(seq)==len(set(seq)) and all(x["elapsed_mono_ns"]>=0 and x["headers_ns"]>=x["start_ns"]
          for x in rows), "duplicate transport ID or impossible duration")
    requests=[r for r in rows if wall(marker)<=r["start_ns"]<=wall(final)]
    check(all("/namespaces/" not in r["path"] or "/namespaces/"+marker["namespace"]+"/" in r["path"]
              for r in requests), "foreign operator request")
    return dict(request_count=len(requests),http_429=sum(x["code"]==429 for x in requests)
             if len(seq)==max(seq) else None,transport_failures=sum(bool(x["failed"]) for x in requests),
             operator_headers_s=sum(x["elapsed_mono_ns"] for x in requests)/NS)


def first_event(stream,slot,condition):
    return next((r for r in stream if condition(r["result"][slot])),None)


def subjects(entry,streams,init,changes):
    polls=streams["pods"]
    states=streams["assessments"]
    deployments=streams["deployments"]
    presence=[{p["slot"] for p in row["result"]} for row in polls]
    extra=defaultdict(set)
    running=defaultdict(set)
    for r in polls:
        for p in r["result"]:
            s=p["slot"]
            if p["uid"]!=init[s]["uid"]:
                extra[s].add(p["uid"])
                if any(c["running"] for c in p["containers"]):
                    running[s].add(p["uid"])
    through=min(mono(rows[-1],"start") for rows in streams.values())
    result=[]
    timing=[]
    for slot,(post,t0,commit,read2) in changes.items():
        state=first_event(states,slot,action)
        scale=first_event(deployments,slot,scaled)
        check(state is None or read2, "revocation without signed read")
        first,final,gaps,returns=absences(polls,[slot in p for p in presence])
        confirm=final["confirmation"] if final else None
        early=first["confirmation"] if first else None
        def combine(pod):
            if not (pod and state and scale and read2):
                return None
            return max((pod,state,scale),key=mono)
        verified=combine(confirm) if (action(states[-1]["result"][slot]) and
                                       scaled(deployments[-1]["result"][slot])) else None
        first_verified=combine(early)
        if verified:
            timing.append(verified)
        def delay(r):
            return (wall(r)-t0)/NS if r else None
        def seq(r):
            return r["seq"] if r else None
        def bound(r,side):
            return (mono(r)-mono(post,side))/NS if r else None
        item=dict(**entry,slot=slot,primary_eligible=entry["first"] and entry["status"]=="ok",
            t0_ns=t0,commit_ns=commit,source_post=seq(post),source_read=seq(read2),state_seq=seq(state),
            scale_seq=seq(scale),early_seq=seq(early),final_seq=seq(confirm),
            first_read_s=delay(read2),state_seen_s=delay(state),scale_seen_s=delay(scale),
            first_api_s=delay(early),api_confirmation_s=delay(confirm),first_verified_s=delay(first_verified),
            verified_s=delay(verified),first_exit=first["stop"] if first else None,
            mono_low_s=bound(verified,"end"),mono_high_s=bound(verified,"start"),
            last_pod_utc_s=delay(polls[-1]),last_pod_mono_low_s=(mono(polls[-1])-mono(post))/NS,
            last_pod_mono_high_s=(mono(polls[-1])-mono(post,"start"))/NS,
            common_through_s=(through-mono(post))/NS,holes=gaps,reappearances=returns,
            replacement_uids=len(extra[slot]),replacement_running_uids=len(running[slot]))
        result.append(item)
    return result,timing


def count_at(items,key,h):
    return sum(x[key] is not None and x[key]<=h for x in items)


def reconstruct(entry,record,registration,images):
    folder=SRC/"raw"/entry["attempt"]
    raw=lines(folder/"p3.jsonl.gz")
    validate_sequence(raw)
    valid=entry["status"]=="ok"
    check(raw[-1]["name"]==("captured" if valid else "failed") and
          all(r["attempt_id"]==folder.name and r["campaign"]==record["campaign"] and
              r["namespace"]==record["namespace"] and r["host"]==raw[0]["host"] and
              r["target"]=="kind-wsl" and not r["pilot"] and
              all(r[k]==entry[k] for k in ("block","size","workers")) for r in raw),
              "P3 scope")
    errors={r["name"] for r in raw if r["status"]!="OK" or r["returncode"]!=0}
    check(errors==(set() if valid else {"usage","failed"}),"instrument failure other than node metrics")
    marker=single(r for r in raw if r["name"]=="barrier")
    plan=single(r["result"] for r in raw if r["name"]=="plan")
    def select(k,before=False):
        return [r for r in raw if r["name"]==k and ((r["seq"]<marker["seq"])==before)]
    streams={k:select(k) for k in ("pods","assessments","deployments")}
    pre={k:select(k,True)[-1]["result"] for k in streams}
    check(all(rows and all(x["code"]==200 for x in rows) and
              all(mono(a)<mono(b) for a,b in zip(rows,rows[1:])) for rows in streams.values()),
          "missing or unordered API stream")
    init=identities(plan,pre,streams,marker,images)
    changes=sources(folder,plan["refs"],marker,raw)
    items,timing=subjects(entry,streams,init,changes)
    complete=len(timing)==entry["size"]
    check(not valid or complete, "published baseline unexpectedly censored")
    last=max(timing,key=mono) if complete else None
    polls=streams["pods"]
    gaps=[(mono(b)-mono(a))/NS for a,b in zip(polls,polls[1:])]
    origin=min(r["t0_ns"] for r in items)
    def med(k):
        vals=[x[k] for x in items if x[k] is not None]
        return median(vals) if vals else None
    metric_rows=select("metrics",True)[-1:]+select("metrics")
    out=dict(**entry,verified=len(timing),spread_s=(max(x["t0_ns"] for x in items)-origin)/NS,
             convergence_s=(max(wall(x) for x in timing)-origin)/NS if complete else None,
             convergence_mono_low_s=(mono(last)-min(mono(v[0]) for v in changes.values()))/NS if complete else None,
             convergence_mono_high_s=(mono(last)-min(mono(v[0],"start") for v in changes.values()))/NS if complete else None,
             first_read_median_s=med("first_read_s"),state_median_s=med("state_seen_s"),scale_median_s=med("scale_seen_s"),
             api_confirmation_median_s=med("api_confirmation_s"),verified_median_s=med("verified_s"),
             sample_median_s=median(gaps),sample_max_s=max(gaps),holes=sum(x>GAP/NS for x in gaps),
             reappearances=sum(r["reappearances"] for r in items),
             replacement_uids=sum(r["replacement_uids"] for r in items),
             replacement_running_uids=sum(r["replacement_running_uids"] for r in items),
             max_pod_horizon_s=max(r["last_pod_utc_s"] for r in items),
             convergence_seq=last["seq"] if last else None,last_pod_seq=polls[-1]["seq"],
             **metrics(metric_rows,registration,entry),**usage(folder,raw,marker),
             **transport(entry,marker,metric_rows[-1]))
    for name,rows in streams.items():
        for key,value in follow(rows[-1],last or marker).items():
            out[name+"_"+key]=value if last else None
    out["follow_pods_3s"]=bool(last and out["pods_mono_start_s"]>=3)
    out["follow_all_3s"]=bool(last and min(out[n+"_mono_start_s"] for n in streams)>=3)
    for h in HZ:
        out["confirmed_"+str(h)]=count_at(items,"verified_s",h)
        out["early_"+str(h)]=count_at(items,"first_verified_s",h)
        out["mono_certain_"+str(h)]=count_at(items,"mono_high_s",h)
        out["mono_possible_"+str(h)]=count_at(items,"mono_low_s",h)
        out["covered_"+str(h)]=sum(x["common_through_s"]>=h for x in items)
    return out,items

def quantile(xs,p):
    y=sorted(xs)
    f=(len(y)-1)*p
    return y[int(f)]+(y[math.ceil(f)]-y[int(f)])*(f%1)


def bootstrap(xs,stat,key):
    """Resample whole waves within cells, or paired block differences."""
    if len(xs)<5:
        return None
    if len(set(xs))==1:
        return [xs[0],xs[0]]
    rng=random.Random(key)
    values=[stat(rng.choices(xs,k=len(xs))) for i in range(5000)]
    return [quantile(values,p) for p in (.025,.975)]


def bounds(confirmed,unobserved,total):
    check(0<=confirmed<=confirmed+unobserved<=total and total>0,"invalid horizon denominator")
    return [confirmed/total,(confirmed+unobserved)/total]


def groups(waves):
    for n in SIZES:
        group=[x for x in waves if x["size"]==n]
        yield "all",n,"all",group
        for c in CONC:
            yield "all",n,c,[x for x in group if x["workers"]==c]
        if n==80:
            for v in ("1.0","1.1"):
                yield v,n,"all",[x for x in group if x["version"]==v]


MEASURES=("spread_s","convergence_s","queue_mean_s","work_mean_s","queue_minus_work_s","queue_depth_peak",
    "controller_cpu_s","controller_rss_peak_bytes","first_read_median_s","state_median_s","api_confirmation_median_s",
    "verified_median_s","sample_median_s","node_peak_usage_nanocores","collector_mean_s","status_update_mean_s")


def panels(waves):
    cells=[]
    horizons=[]
    for version,n,c,group in groups(waves):
        tag=dict(version=version,size=n,workers=c)
        first=[x for x in group if x["first"]]
        valid=[x for x in first if x["status"]=="ok"]
        final=[x for x in group if x["status"]=="ok"]
        total=n*len(first)
        lost=total-n*len(valid)
        known=total-lost
        check(len(valid)==len({x["trial"] for x in valid}), "duplicate first attempt")
        def tally(key,data=None):
            return sum(x[key] for x in (valid if data is None else data))
        def middle(key):
            return median(x[key] for x in valid)
        cell=dict(**tag,planned=(40 if c=="all" else 10) if version=="all" else None,
            attempts=len(group),first=len(first),valid_first=len(valid),valid_all=len(final),
            failures_first=len(first)-len(valid),full_convergence_n=len(valid),
            stats_reads=tally("stats_reads",group),stats_unknown=tally("stats_unknown",group),
            slow_stats=tally("slow_stats",group),
            **{k:middle(k) for k in MEASURES},
            convergence_q1_s=quantile([x["convergence_s"] for x in valid],.25),
            convergence_q3_s=quantile([x["convergence_s"] for x in valid],.75),
            convergence_mono_low_s=middle("convergence_mono_low_s"),
            convergence_mono_high_s=middle("convergence_mono_high_s"),
            replacement_uids=tally("replacement_uids"),
            replacement_running_uids=tally("replacement_running_uids"),
            waves_replaced=sum(x["replacement_uids"]>0 for x in valid),
            waves_running=sum(x["replacement_running_uids"]>0 for x in valid),
            waves_utc_end_3s=sum(x["pods_utc_end_s"]>=3 for x in valid),
            waves_utc_start_3s=sum(x["pods_utc_start_s"]>=3 for x in valid),
            waves_mono_end_3s=sum(x["pods_mono_end_s"]>=3 for x in valid),
            waves_mono_start_3s=tally("follow_pods_3s"),
            waves_all_start_3s=tally("follow_all_3s"),
            max_pod_horizon_s=max(x["max_pod_horizon_s"] for x in valid),
            **{k:tally(k) for k in ("holes","reappearances","workqueue_requeues","reconcile_errors",
                                   "transport_failures","http_429","request_count")},
            client_wait_known=sum(x["client_wait_s"] is not None for x in valid))
        for k in ("convergence_s","queue_mean_s","work_mean_s","queue_minus_work_s","controller_cpu_s",
                  "controller_rss_peak_bytes"):
            cell[k+"_ci95"]=bootstrap([x[k] for x in valid],median,f"{SEED}-cell-{n}-{c}-{k}-{version}"
                                       if c=="all" else f"{SEED}-cell-{n}-{c}-{k}")
        cells.append(cell)
        for h in HZ:
            exact="confirmed_"+str(h)
            confirmed=tally(exact)
            early=tally("early_"+str(h))
            retry=tally(exact,final)
            rates=[x[exact]/n for x in valid]
            row=dict(**tag,horizon_s=h,launched=total,valid=known,unknown=lost,confirmed=confirmed,
                     observed_rate=confirmed/known,launched_bounds=bounds(confirmed,lost,total),
                     valid_wave_ic95=bootstrap(rates,mean,f"{SEED}-rate-{n}-{c}-{h}-{version}"
                                              if c=="all" else f"{SEED}-rate-{n}-{c}-{h}"),
                     early=early,early_rate=early/known,early_bounds=bounds(early,lost,total),
                     earliest_minus_final=early-confirmed,
                     mono_valid_count_bounds=[tally("mono_certain_"+str(h)),tally("mono_possible_"+str(h))],
                     common_through_horizon=tally("covered_"+str(h)),
                     valid_with_retries=n*len(final),confirmed_with_retries=retry)
            for tag_name,include in (
                 ("end_pods",lambda x:x["pods_mono_end_s"]>=3),
                 ("start_pods",lambda x:x["follow_pods_3s"]),
                 ("start_all",lambda x:x["follow_all_3s"])):
                selected=[x for x in valid if include(x)]
                yes=tally(exact,selected)
                missing=total-n*len(selected)
                row[tag_name+"_confirmed"]=yes
                row[tag_name+"_unknown"]=missing
                row[tag_name+"_bounds"]=bounds(yes,missing,total)
            horizons.append(row)
    return cells,horizons


def contrasts(waves):
    by=defaultdict(dict)
    for r in waves:
        if r["first"] and r["status"]=="ok":
            by[r["size"],r["workers"]][r["block"]]=r
    result=[]
    for source in sorted(by):
        n,c=source
        for dest in ((2*n,c),(n,2*c)):
            if dest not in by:
                continue
            blocks=sorted(set(by[source]) & set(by[dest]))
            for k in ("confirmed_10s","queue_mean_s","convergence_s"):
                def value(x):
                    return x["confirmed_10"]/x["size"] if k=="confirmed_10s" else x[k]
                diff=[value(by[dest][b])-value(by[source][b]) for b in blocks]
                nz=sum(x!=0 for x in diff)
                check(nz<6,"unexpectedly testable contrast")
                result.append(dict(size=n,workers=c,to_size=dest[0],to_workers=dest[1],metric=k,
                    blocks=blocks,deltas=diff,n=len(blocks),nonzero=nz,
                    median=median(diff),ci95=bootstrap(diff,median,f"{SEED}-pair-{source}-{dest}-{k}"),
                    sign_p=None,holm_p=None))
    return result


def same(x,y):
    if isinstance(x,list):
        return isinstance(y,list) and len(x)==len(y) and all(same(a,b) for a,b in zip(x,y))
    if x is None or y is None or type(x) is int and type(y) is int:
        return x==y
    return math.isclose(x,float(y),abs_tol=1e-8,rel_tol=0.)


def compare(waves,items,cells,horizons,pairs):
    """The historical published values are checks only, never estimation inputs."""
    old=json.loads(read(SRC/"derived/p3.json"))
    archived={r["attempt"]:r for r in old["records"]}
    subjects_by_attempt=defaultdict(list)
    for r in items:
        subjects_by_attempt[r["attempt"]].append(r)
    check(len(waves)==len(archived)==83 and len(items)==3340 and len(pairs)==72, "attempt cardinality")
    valid=[r for r in waves if r["status"]=="ok"]
    check(sum(r["first"] for r in valid)==74 and len(valid)==78 and
          len({r["trial"] for r in valid})==78 and
          sum(r["size"] for r in valid)==2940,"successful attempts must be unique per trial")
    for record in waves:
        a=record["attempt"]
        row=archived[a]
        check(all(row[k]==record[k] for k in ("trial","first","status","size","workers","block","retry_of")),
              "published registry mismatch")
        if record["status"]!="ok":
            continue
        pub=row["wave"]
        for k in set(record)&set(pub):
            if k not in ("attempt","status"):
                check(same(record[k],pub[k]),"wave mismatch "+k)
        published=json.loads(read(SRC/"raw"/a/"p3-wave.jsonl"))
        targets={x["slot"]:x for x in published["artifacts"]}
        for x in subjects_by_attempt[a]:
            prev=targets[x["slot"]]
            for k in ("t0_ns","verified_s","state_seen_s","scale_seen_s","api_confirmation_s","first_read_s",
                      "reappearances"):
                check(same(x[k],prev[k]),"artifact mismatch "+k)
            check(same(x["first_verified_s"],pub["first_verified_s"][x["slot"]]),
                  "published early sequence mismatch")
    for r in old["cells"]:
        key=(r["size"],r["workers"])
        cell=single(x for x in cells if (x["size"],x["workers"])==key)
        for k in MEASURES:
            check(same(cell[k],r["metrics"][k]["median"]),"cell median mismatch "+k)
            if k+"_ci95" in cell:
                check(same(cell[k+"_ci95"],r["metrics"][k]["median_ci95"]),"cell CI mismatch "+k)
        for x in horizons:
            if (x["size"],x["workers"])==key:
                p=r["by_horizon"][str(x["horizon_s"])]
                for k,v in (("confirmed","confirmed"),("launched_bounds","observable_bounds"),
                            ("early","first_streak_confirmed"),("valid_wave_ic95","wave_bootstrap_ci95")):
                    check(same(x[k],p[v]),"horizon mismatch "+k)
    for x,y in zip(pairs,old["contrasts"],strict=True):
        check([x["size"],x["workers"]]==y["start"] and [x["to_size"],x["to_workers"]]==y["end"]
              and x["metric"]==y["metric"] and x["sign_p"]==y["sign_p"] and x["holm_p"]==y["holm_p"]
              and same(x["median"],y["summary"]["median"]) and same(x["ci95"],y["summary"]["median_ci95"]),
              "paired comparison")
    for r in csv.DictReader(io.StringIO(read(SRC/"derived/p3-strata.csv").decode())):
        match=[x for x in cells if x["workers"]=="all" and x["version"]==r["version"]
               and x["size"]==int(r["size"])]
        x=single(match)
        for k,v in r.items():
            if k in x and k!="version":
                check(same(x[k],v),"version mismatch "+k)
    special=single(x for x in horizons if (x["version"],x["size"],x["workers"],x["horizon_s"])==("all",80,"all",10))
    check([special[k] for k in ("confirmed","early","unknown","valid")]==[363,941,320,1280],
          "P3-80 sensitivity")

def report(waves,items):
    first=[x for x in waves if x["first"]]
    valid=[x for x in first if x["status"]=="ok"]
    scope=[x for x in items if x["primary_eligible"]]
    short=[x for x in valid if x["pods_utc_end_s"]<3]
    refs={"p3-01-20-1":2.997013,"p3-01-80-1":2.993899,"p3-02-80-2":2.999304,"p3-03-80-4":2.947444}
    check({x["trial"]:round(x["pods_utc_end_s"],6) for x in short}==refs, "short UTC followups")
    check({x["trial"] for x in valid if x["pods_mono_end_s"]<3}==set(refs),"short monotonic followups")
    counts={}
    for stream in ("pods","assessments","deployments"):
        for clock in ("mono","utc"):
            for side in ("start","end"):
                key=f"{stream}_{clock}_{side}_s"
                counts[key]=sum(x[key]>=3 for x in valid)
    return dict(scope="baseline/main",attempts=len(waves),planned=160,first=len(first),
        valid_first=len(valid),first_invalid=len(first)-len(valid),subjects=len(scope),
        subjects_unknown=sum(x["size"] for x in first if x["status"]=="invalid"),
        any_replacements=sum(x["replacement_uids"]>0 for x in valid),
        any_running=sum(x["replacement_running_uids"]>0 for x in valid),
        max_pod_horizon_s=max(x["last_pod_utc_s"] for x in scope),
        valid_with_retries=sum(x["status"]=="ok" for x in waves),
        max_pod_horizon_with_retries_s=max(x["max_pod_horizon_s"] for x in waves if x["status"]=="ok"),
        latest_pod_horizon_trial_with_retries=max((x for x in waves if x["status"]=="ok"),
                                                  key=lambda x:x["max_pod_horizon_s"])["trial"],
        waves_follow_3s=counts,waves_follow_all_start_3s=sum(x["follow_all_3s"] for x in valid),
        short_end_utc=[{k:x[k] for k in ("trial","pods_utc_end_s","pods_utc_start_s",
            "pods_mono_end_s","pods_mono_start_s")} for x in short],
        exploratory_invalid_pods=sum(x["status"]=="invalid" and x["follow_pods_3s"] for x in first),
        exploratory_invalid_all=sum(x["status"]=="invalid" and x["follow_all_3s"] for x in first),
        first_streak_loss_10s={n:dict(Counter(x["first_exit"] for x in scope if
                    x["size"]==n and x["first_verified_s"]<=10<x["verified_s"])) for n in SIZES},
        last_pod_reached_utc_horizon={h:sum(x["last_pod_utc_s"]>=h for x in scope) for h in HZ},
        any_gap=sum(x["holes"]>0 for x in valid),previous_reproduced=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,help="Nouveau dossier de contrôle au sein de la campagne")
    args=parser.parse_args()
    out=(args.out or ROOT/"derived").resolve()
    check(out.is_relative_to(ROOT) and not out.is_relative_to(SRC) and
          (not args.out or not out.exists()),"use a new folder within the review")
    out.mkdir(mode=0o700,exist_ok=not args.out)
    images=json.loads(read(SRC/"inventory/images.json"))
    waves,items=[],[]
    for entry,record,ident in registry():
        wave,subjects=reconstruct(entry,record,ident,images)
        waves.append(wave)
        items.extend(subjects)
    cells,horizons=panels(waves)
    pairs=contrasts(waves)
    compare(waves,items,cells,horizons,pairs)
    summary=report(waves,items)
    short=[x for x in waves if x["first"] and x["status"]=="ok" and x["pods_utc_end_s"]<3]
    for name,rows in (("attempts",waves),("subjects",items),("short-follow",short),
                      ("cells",[x for x in cells if x["workers"]!="all"]),
                      ("strata",[x for x in cells if x["workers"]=="all"]),
                      ("horizons",horizons),("paired",pairs)):
        csv_write(out,name,rows)
    dest=out/"p3-review.json"
    check(dest.resolve()==dest,"linked output")
    dest.write_text(json.dumps(summary,ensure_ascii=False,allow_nan=False,indent=2)+"\n",encoding="utf-8")
    print({k:v for k,v in summary.items() if not isinstance(v,(dict,list))})


if __name__=="__main__":
    main()

