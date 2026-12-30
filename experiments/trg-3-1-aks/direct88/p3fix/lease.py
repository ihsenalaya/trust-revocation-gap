"""Fresh, signed pre-release checkpoint. All interactions are private to the collector Pod."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import base64, calendar, datetime, hashlib, json, os, re, time

S=10**9
MIN_START=500_000_000
CLOCK=5_000_000
TAG="trg31.io/direct88"
ATA="artifacttrustassessments"
PHASES=("drained","request","issued","appraised","pending","fenced","ready","released")
REASON="TRG31 P3Fix drained renewal"

def need(ok,key):
    if not ok:raise ValueError("p3fix_"+key)

def ns(text):
    m=re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(?:Z|\+00:00)",text)
    need(m,"utc")
    return calendar.timegm(datetime.datetime.fromisoformat(m[1]).timetuple())*S+int((m[2] or "").ljust(9,"0"))

def stamp():return [time.monotonic_ns(),time.time_ns(),time.monotonic_ns()]

def hashof(x):return hashlib.sha256(x).hexdigest()

def transition(w,phase,receive=False):
    key=hashof((w.root/"multi.json").read_bytes()).encode()
    left=stamp()
    path=w.root/("fix."+phase)
    if receive:
        while True:
            w.guard()
            if path.exists():
                need(path.resolve()==path and path.is_file() and path.stat().st_nlink==1,"signal_file")
                data=path.read_bytes()
                if len(data)>=len(key):
                    need(data==key,"signal")
                    break
            need(time.monotonic_ns()-left[0]<38*S,"handshake_timeout")
            time.sleep(.005)
    else:
        with path.open("xb") as f:
            f.write(key)
            f.flush()
    w.event("handoff",left,dict(phase=phase,receive=receive,pin=key.decode()))

def snapshot(w,kind="channels"):
    w.guard()
    left=stamp()
    fetched=w.api.req("configmaps",selector="trg31.io/manager=controller31")
    wanted={name+n for n in w.names for name in ("trg31-anchor-","trg31-decision-")}
    items=[x for x in fetched["items"] if x["metadata"]["name"] in wanted]
    byname={x["metadata"]["name"]:x for x in items}
    need(len(items)==len(byname)==len(wanted),"incomplete_channels")
    result={n:w.channel(n,byname) for n in w.names}
    for group in result.values():
        for output in group.values():output["list_rv"]=fetched["metadata"]["resourceVersion"]
    return w.event(kind,left,result)

def prep(w):
    # The existing scheduler first drains all inflight work, including errors.
    transition(w,"pause")
    transition(w,"drained",True)
    w.ctx_stop.set()
    w.renewal.join(10)
    need(not w.renewal.is_alive(),"renewal_active")
    w.prior=snapshot(w,"prior_channels")["data"]
    transition(w,"request",True)
    # No extra signing key and no synthetic lease. All claims are independently
    # appended and synced by the established evidence server before its next GET.
    left=stamp()
    store=w.srv.RequestHandlerClass.store
    issued={}
    with store.lock:
        for n,t in w.names.items():
            ref=t["image"]
            old=store.latest[ref]["statement"]
            need(old["status"]=="trusted","old_state")
            x=store.issue(ref,"trusted",REASON)
            need(x["statement"]["version"]==old["version"]+1,"next_version")
            issued[n]=x
    w.issued=issued
    w.event("fresh",left,issued)
    transition(w,"issued")
    transition(w,"ready",True)

def record(pair,n):
    anchor=pair["trg31-anchor-"+n]
    pub=pair["trg31-decision-"+n]
    need(anchor["rv"] and pub["rv"] and anchor["list_rv"]==pub["list_rv"],"versions")
    return json.loads(anchor["data"]["record"]),pub["data"]

def grant(n,pair,prior,claim,ata,dep,key,at):
    current,pub=record(pair,n)
    old,previous=record(prior,n)
    bind=current["Binding"]
    st=claim["statement"]
    sign=ns(st["issued_at"])
    expires=ns(current["Expires"])
    decided=ns(current["Decided"])
    need(st["status"]=="trusted" and st["reason"]==REASON and claim["signing_key_b64"]==key,"claim")
    need(old["State"]==previous["state"]=="TRUSTED" and previous["operational"]=="applied"
         and previous["generation"]==str(old["Generation"]) and old["Binding"]==bind,"before")
    need(bind["AssessmentUID"]==pub["assessmentUID"]==ata["uid"] and
         bind["WorkloadUID"]==pub["workloadUID"]==dep["uid"] and
         bind["Backend"]==pub["backend"]=="B" and bind["Image"]==pub["image"]==st["subject"],"binding")
    for p in ("trg31-anchor-","trg31-decision-"):
        name=p+n
        need(pair[name]["uid"]==prior[name]["uid"] and pair[name]["rv"]!=prior[name]["rv"],"write")
    gen=current["Generation"]
    need(current["State"]==pub["state"]=="TRUSTED" and pub["operational"]=="applied" and not current["Action"]
         and current["Version"]==st["version"]>old["Version"] and gen==old["Generation"]+1
         and current["Digest"]==claim["payload_sha256"] and pub["generation"]==str(gen)
         and current["KeyPin"]==old["KeyPin"]==hashof(json.dumps(key).encode()),"current")
    need(ns(old["Issued"])<sign==ns(current["Issued"])<=ns(claim["server_committed_at"])<=decided==ns(pub["decidedAt"])<=at
         and expires==ns(pub["expiresAt"])==sign+12*S and expires-at>MIN_START+CLOCK,"lease")
    cond,=ata["condition"]
    need(cond["status"]=="True" and cond["observedGeneration"]==1 and
         cond["message"]=="generation=%d operational=applied"%gen,"applied")
    return expires

def fence(w):
    # One live reader per view, all from the same API. The dispatcher's
    # quiescence ends only after all marker participants have been released.
    def policies():
        left=stamp()
        obj=w.api.req("networkpolicies")
        need(not obj["metadata"].get("continue") and obj["metadata"]["resourceVersion"],"policy_list")
        names={"trustgap-quarantine-"+n for n in w.names}
        found=[x for x in obj["items"] if x["metadata"]["name"] in names]
        need(not found,"policy_remaining")
        w.event("np_absence",left,dict(rv=obj["metadata"]["resourceVersion"],remaining=len(found)))
    with ThreadPoolExecutor(max_workers=6) as pool:
        views={k:pool.submit(w.observe,k) for k in ("deployments","replicasets","pods",ATA)}
        p=pool.submit(policies)
        s=pool.submit(snapshot,w)
        p.result()
        items={k:x.result()["data"]["items"] for k,x in views.items()}
        w.first=s.result()["data"]
    need(w.profile_ready(items["pods"],w.doc),"pods")
    need(items["replicasets"].keys()==w.names.keys(),"replicasets")
    need(all(x["scale"]==1 and not x["marker"] for x in items["deployments"].values()),"scale")
    need(all(w.profile_trust(x,"TRUSTED") for x in items[ATA].values()),"status")
    start=stamp()
    deadlines={n:grant(n,w.first[n],w.prior[n],w.issued[n],items[ATA][n],items["deployments"][n],w.public,start[1])
               for n in w.names}
    need(len(deadlines)==len(w.names),"cohort")
    w.event("admission",start,dict(count=len(deadlines),expires_min=min(deadlines.values())))
    need(min(deadlines.values())>time.time_ns()+MIN_START+CLOCK,"short_grant")
    return min(deadlines.values())

def cost(sample):
    lines=sample["data"]
    return int(sum(float(line.split()[-1]) for line in lines if line.startswith("trg31_multi_kube_requests_total{")))

def replay(rows,op,mark,doc,public):
    def one(name):
        x,=(x for x in rows if x["kind"]==name)
        return x
    tags=[x for x in op if x["event"]=="trg31_multi_prepare"]
    need(tuple(x["phase"] for x in tags)==PHASES,"stages")
    phase={x["phase"]:x["clock"] for x in tags}
    need(all(a["clock"]["hi_ns"]<=b["clock"]["lo_ns"] for a,b in zip(tags,tags[1:])),"phase_order")
    need(phase["ready"]["hi_ns"]<mark["start"][0]<=mark["end"][2]<phase["released"]["lo_ns"],"handoff")
    need(not any(phase["drained"]["hi_ns"]<=x["clock"]["lo_ns"]<=phase["released"]["lo_ns"] for x in op
                 if x["event"] in ("trg31_multi_dispatch","trg31_multi_end")),"concurrent")
    first=one("prior_channels")
    before=one("fresh")
    snap,final=[x for x in rows if x["kind"]=="channels"]
    need(first["seq"]<before["seq"]<snap["seq"]<one("admission")["seq"]<mark["seq"]<final["seq"],"order")
    need(phase["request"]["hi_ns"]<=before["start"][0] and before["end"][2]<=phase["issued"]["lo_ns"],"issued")
    def last(kind):return [x["data"]["items"] for x in rows if x["seq"]<mark["seq"] and x["kind"]==kind][-1]
    aa,dd=last(ATA),last("deployments")
    signed=before["data"]
    latest=max(ns(x["data"]["signed"]["server_committed_at"]) for x in rows if x["kind"]=="revoke")
    ends=[]
    for n in doc["placements"]:
        x=signed[n]
        r=grant(n,snap["data"][n],first["data"][n],x,aa[n],dd[n],public,mark["end"][1])
        need(r>latest+CLOCK,"expired_during_trigger")
        ends.append(r)
    metrics=[x for x in rows if x["kind"]=="metrics" and x["seq"]<mark["seq"]]
    need(len(metrics)==2 and len(ends)==len(doc["fleet"]["targets"]),"count")
    need(one("np_absence")["data"]["remaining"]==0 and
         one("admission")["data"]==dict(count=len(ends),expires_min=min(ends)),"admission")
    return dict(valid_at_barrier=len(ends),min_margin_ns=min(ends)-mark["end"][1],
                min_commit_margin_ns=min(ends)-latest,refresh_ns=phase["ready"]["hi_ns"]-phase["request"]["lo_ns"],
                pause_ns=phase["released"]["hi_ns"]-phase["drained"]["lo_ns"],
                preparation_api_calls=cost(metrics[-1])-cost(metrics[0]),preparation_io_limit=6)
