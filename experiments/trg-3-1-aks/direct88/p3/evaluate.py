"""Reduce captured private P3 evidence only. No cluster or Blob client."""
import base64, calendar, collections, datetime, hashlib, json, statistics
from src import p5_source

S=10**9
ATA="artifacttrustassessments"

def need(ok):
    if not ok:raise ValueError("p3_evidence")

def utc(text):
    date=datetime.datetime.fromisoformat(text.replace("Z","+00:00"))
    need(date.utcoffset()==datetime.timedelta())
    return calendar.timegm(date.utctimetuple())*S+date.microsecond*1000

def state(x,want):
    src=x["source"]
    return (x["observed"]==1 and x["state"]==want and len(src)==1 and
            src[0]["type"]=="ControlledEvidence" and src[0].get("observed") and
            src[0].get("state")==want and src[0].get("lastCheckedAt") and
            src[0].get("evidenceTimestamp") and
            (x["action"]=="evict" if want=="REVOKED" else not x["action"]))

def ready(pods,doc):
    if set(pods)!=set(doc["placements"]):return False
    ids=set()
    for i,t in enumerate(doc["fleet"]["targets"]):
        n=t["workload"]
        if len(pods[n])!=1:return False
        p=pods[n][0]
        if p["deleting"] or not p["ready"]:return False
        need(p["container"] and p["uid"] and not p["restarts"] and p["node"]==doc["placements"][n])
        need(p["imageID"].split("@")[-1].split("://")[-1] in doc["images"][i])
        ids.update((p["container"],p["uid"]))
    need(len(ids)==2*len(pods))
    return True

def lines(p):
    return [json.loads(x) for x in p.read_bytes().splitlines()]

def replay(root):
    doc=json.loads((root/"plan.json").read_bytes())
    c=json.loads((root/"clock.json").read_bytes())
    ticks=c["samples"]
    need(len(ticks)==c["count"]>=481 and not c["error"] and all(a<=b for a,_,b in ticks))
    need(all(200000000<=y[0]-x[0]<=300000000 for x,y in zip(ticks,ticks[1:])))
    need(max(t-a for a,t,b in ticks)-min(t-b for a,t,b in ticks)==c["span_ns"]<=5000000)
    fleet=doc["fleet"]
    names={t["workload"]:t["image"] for t in fleet["targets"]}
    size=len(names)
    rows=lines(root/"samples.jsonl")
    need(all(x["seq"]==i and x["start"][0]<=x["start"][2]<=x["end"][0]<=x["end"][2] for i,x in enumerate(rows,1)))
    mark,=[x for x in rows if x["kind"]=="barrier"]
    before=rows[:mark["seq"]-1]
    after=rows[mark["seq"]:]
    samples={r["kind"]:r["data"]["items"] for r in before if r["kind"] in ("pods",ATA,"deployments")}
    def sample(kind):return samples[kind]
    init=sample("pods")
    need(ready(init,doc) and all(state(x,"TRUSTED") for x in sample(ATA).values()))
    need(all(x["scale"]==1 and not x["marker"] for x in sample("deployments").values()))
    a,b=lines(root/"identity.jsonl")
    need(a["identity"]==b["identity"] and a["sha256"]==b["sha256"]==doc["pins"]["operator"])
    need(ticks[480][0]<=a["mono_ns"]<b["mono_ns"]<=ticks[-1][0])
    op=lines(root/"operator.jsonl")
    decisions=[x for x in op if x["event"]=="trg31_decision"]
    tags={x["uid"]:n for n,x in sample(ATA).items()}
    seen=set()
    for x in decisions:
        n=tags[x["assessmentUID"]]
        need(x["image"]==names[n] and x["workloadUID"]==sample("deployments")[n]["uid"] and x["backend"]=="B")
        if x["state"] not in ("TRUSTED","REVOKED"):raise ValueError("secondary_decision")
        if x["state"]=="TRUSTED":seen.add(n)
        else:need(x["mono_before_ns"]>=mark["end"][2] and n in seen)
    need(seen==set(names))
    starts=[x for x in op if x["event"]=="trg31_multi_start"]
    first,=starts
    need(first["targets"]==size and first["backend"]=="B" and first["mode"]=="native" and
         first["action"]=="evict" and first["concurrency"]==doc["lineage"]["stimulus"]["workers"] and
         first["plan_sha256"]==hashlib.sha256((root/"multi.json").read_bytes()).hexdigest())
    dispatch=[x for x in op if x["event"]=="trg31_multi_dispatch"]
    stop=[x for x in op if x["event"]=="trg31_multi_end"]
    need(len(dispatch)==len(stop)==len({x["request_id"] for x in dispatch}) and
         {x["request_id"] for x in dispatch}=={x["request_id"] for x in stop})
    src=root/"raw"/f"p3-{doc['rank']:02d}"/"source"
    public=base64.b64encode((src/"public.raw").read_bytes()).decode()
    access=lines(src/"access.jsonl")
    signed={}
    for x in lines(src/"evidence_log.jsonl"):
        s=x["statement"]
        key=(s["subject"],s["version"])
        need(key not in signed and x["signing_key_b64"]==public and p5_source.source.verify_statement(x))
        signed[key]=x["payload_sha256"]
    requests=[x for x in after if x["kind"]=="revoke"]
    need(len(requests)==size and {r["data"]["name"] for r in requests}==names.keys())
    issues={}
    for r in requests:
        n=r["data"]["name"]
        x=r["data"]["signed"]
        s=x["statement"]
        need(s["subject"]==names[n] and s["status"]=="revoked" and
             signed[s["subject"],s["version"]]==x["payload_sha256"] and p5_source.source.verify_statement(x))
        issued=utc(s["issued_at"])
        need(r["start"][1]-1000<=issued<=utc(x["server_committed_at"])<=r["end"][1]+1000)
        issues[n]=(issued,x["payload_sha256"])
    marker=mark["end"][2]
    inv={ref:n for n,ref in names.items()}
    legs=collections.defaultdict(list)
    calls=[x for x in op if x["event"]=="trg31_multi_source"]
    lookup={x["collector_id"]:x for x in calls}
    need(len(lookup)==len(calls))
    for i,x in enumerate(access,1):
        need(x["seq"]==i and x["http_code"]==200 and x["status"]=="OK")
        rec=x["record"]
        s=rec["statement"]
        n=inv[x["subject"]]
        need(rec["signing_key_b64"]==public and s["subject"]==names[n] and
             signed[names[n],s["version"]]==rec["payload_sha256"] and p5_source.source.verify_statement(rec))
        if x["route"]=="get":
            need(fleet["targets"][lookup[x["request_id"]]["slot"]]["image"]==names[n])
        else:need(x["route"]=="revoke" and s["status"]=="revoked")
        if s["status"]=="revoked":need(rec["payload_sha256"]==issues[n][1])
        legs[n].append(x)
    snapshots=[x["data"] for x in rows if x["kind"]=="channels"]
    need(len(snapshots)==2)
    trust_at=tally=0
    verified={}
    last_gate=None
    stable=None
    endtime=0
    for n in names:
        events=legs[n]
        need(sum(x["route"]=="revoke" for x in events)==1 and
             any(x["route"]=="get" and x["end"]["mono_ns"]<=marker and
                 x["record"]["statement"]["status"]=="trusted" for x in events))
        t0=issues[n][0]
        get=[x["end"]["utc_ns"] for x in events if x["route"]=="get" and x["record"]["statement"]["status"]=="revoked"]
        chan="trg31-decision-"+n
        need(snapshots[0][n][chan]["uid"]==snapshots[1][n][chan]["uid"])
        pub=snapshots[0][n][chan]["data"]
        trust_at+=int(pub["state"]=="TRUSTED" and pub["operational"]=="applied"
                      and utc(pub["expiresAt"])>mark["end"][1])
        final=snapshots[1][n][chan]["data"]
        applied=final["state"]=="REVOKED" and final["operational"]=="applied"
        tally+=applied
        start=confirm=state_at=scale=last=first_absence=None
        gaps=back=0
        replacements=set()
        for row in after:
            kind=row["kind"]
            t=row["end"][1]
            if kind=="pods":
                seen=row["data"]["items"].get(n,[])
                replacements.update(p["uid"] for p in seen if p["uid"]!=init[n][0]["uid"])
                if last is not None and row["end"][2]-last>750000000:
                    gaps+=1
                    start=confirm=None
                last=row["end"][2]
                if seen:
                    back+=int(start is not None)
                    start=confirm=None
                else:
                    first_absence=first_absence or t
                    start=start or row
                    if row["start"][0]-start["end"][2]>=S:confirm=confirm or t
            elif kind in (ATA,"deployments"):
                x=row["data"]["items"][n]
                if kind==ATA:
                    state_at=(state_at or t) if state(x,"REVOKED") else None
                else:
                    scale=(scale or t) if x["scale"]==0 and x["marker"]=="true" else None
        need(not state_at or get)
        when=max(confirm,state_at,scale) if confirm and state_at and scale and get else None
        if when is not None:need(when>=t0)
        verified[n]=dict(t0=t0,read_ns=min(get)-t0 if get else None,first_absence_ns=first_absence-t0 if first_absence else None,
            scale_ns=scale-t0 if scale else None,status_ns=state_at-t0 if state_at else None,
            api_ns=confirm-t0 if confirm else None,verified_ns=when-t0 if when else None,
            gaps=gaps,reappearances=back,replacements=len(replacements),channel_applied=applied)
    latest=max(x["t0"] for x in verified.values())
    earliest=min(x["t0"] for x in verified.values())
    for row in after:
        if row["kind"] not in ("pods",ATA,"deployments"):continue
        endtime=row["end"][1]
        if row["kind"]=="pods":
            if last_gate and row["end"][2]-last_gate>750000000:stable=None
            last_gate=row["end"][2]
        if any(x["verified_ns"] is None or x["t0"]+x["verified_ns"]>endtime for x in verified.values()):continue
        stable=stable or row["end"][2]
    need(endtime>=latest+60*S)
    close={k:[x for x in after if x["kind"]==k][-1]["start"][0] for k in ("pods",ATA,"deployments")}
    strict=bool(stable and min(close.values())-stable>=3*S)
    counts={str(h):sum(x["verified_ns"] is not None and x["verified_ns"]<=h*S for x in verified.values())
            for h in doc["horizons"]}
    done=[x["t0"]-earliest+x["verified_ns"] for x in verified.values() if x["verified_ns"] is not None]
    wait=[x["wait_ns"] for x in dispatch if marker<=x["clock"]["lo_ns"]<=last_gate]
    metrics=[r["data"] for r in rows if r["kind"]=="metrics"]
    def metric(row,k):return float(next(x.split()[-1] for x in row if x.startswith(k+" ")))
    cpu,rss="process_cpu_seconds_total","process_resident_memory_bytes"
    return dict(outcome="ok" if counts["60"]==size and strict else "censored",
        by_horizon=counts,size=size,verified=verified,trigger_spread_ns=latest-earliest,
        first_ns=min(done) if done else None,convergence_ns=max(done) if len(done)==size else None,
        pre_snapshot_applied_unexpired_at_barrier=trust_at,final_channel_applied=tally,
        no_secondary_decision=True,decision_count=len(decisions),
        latest_follow_lower_ns=min(close.values())-stable if stable else None,stable=strict,
        cpu_seconds=metric(metrics[-1],cpu)-metric(metrics[0],cpu),peak_rss=max(metric(x,rss) for x in metrics),
        queue_median_ns=statistics.median(wait) if wait else None,queue_max_ns=max(wait,default=None),
        dispatches=len(dispatch),source_requests=len(calls),
        outcomes=dict(collections.Counter(x["result"] for x in stop)))
