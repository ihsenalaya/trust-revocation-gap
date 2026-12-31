"""Independent, single-use P14 challenge. Original 3.2 readers are untouched."""
import argparse
import json
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import restart3 as v3

v1,v2,r=v3.v1,v3.v2,v3.r
base,pack,need,sha=v1.base,v1.pack,v1.need,v1.sha
UNIT,IMAGE,BINARY=v3.UNIT,v3.IMAGE,v3.BINARY
STRATUM="p1432-fresh-renewal-v1"
ATTEMPT="v32fresh01"
S=v1.S
U=v1.NEAR


def identity(unit,attempt,image,binary,retry):
    need((unit,attempt,image,binary,retry)==(UNIT,ATTEMPT,IMAGE,BINARY,None),"fresh-scope")


def code(lib,binary):
    files=v3.code(lib,binary)
    src=files["collect.py"]
    need(sha(src.encode())=="65c9b3cd4387de829d2bec731a03fed7de2358ab86f5c9765a8141858d962cae","v3-collector")
    # Keep both the clock join and the quiet final shutdown. The single real
    # restart takes place immediately after the first durable denial instead.
    src=lib.replace_once(src,"RESTART_PREVIOUS="+repr((v3.PREVIOUS,v3.V2_RAW,v3.V2_RESULT)),"")
    a=src.index("def restart_control(t,normal):")
    b=src.index("        t.check()",a)
    src=src[:a]+(HERE/"handoff.py").read_text(encoding="utf-8")+"\n"+src[b:]
    for old,new in [
        ('        restart_snapshot(t)\n        restart_stop(t,run["first_stop"])',
         '        fresh_confirm(t,run)\n        restart_stop(t,run["first_stop"])'),
        ('            t.replay_gate.set()\n            end=now()+22*S',
         '''            t.replay_gate.set()
        finally:
            t.replay_gate.set()
    except Exception:
        run["errors"].append(["handoff",stamp()])
        raise


def restart_control(t,normal):
    run=t.data["restart32"]
    binary=t.restart_args[1]
    try:
        try:
            end=now()+22*S'''),
        ('len(run["snapshots"])==1 or','not run["snapshots"] or'),
        ('self.proc=None\n        self.errors=[]','self.proc=None\n        self.fresh_signal=threading.Event()\n        self.errors=[]'),
        ('                with instance.lock:\n                    current=instance.latest',
         '''                with instance.lock:
                    if "armed" in instance.data and "selected" not in instance.data:
                        instance.sign("trusted")
                        instance.data["selected"]=instance.latest["payload_sha256"]
                    current=instance.latest'''),
        ('                    self.sign("trusted")',
         '''                    with self.lock:
                        if "armed" not in self.data:
                            self.sign("trusted")'''),
        ('                    if b"trg32_journal_commit" in line:',
         '''                    if b"TRG31 retry" in line and "commit" in self.data and self.data.get("fences"):
                        self.fresh_signal.set()
                    if b"trg32_journal_commit" in line:'''),
        ('                    run["events"].append([when,json.loads(line)])',
         '''                    run["events"].append([when,json.loads(line)])
                    if b"trg31_scale_fence" in line:
                        t.data.setdefault("fences",[]).append([when,line.decode("utf8","strict")])'''),
        ('        first=due=now()\n        while True:\n            wait(due)',
         '''        first=due=now()
        while True:
            if "commit" in data and "restart32" not in data:
                if self.fresh_signal.wait(max(0,(due-now())/S)):
                    fresh_launch(self)
            wait(due)'''),
        ('                if not valid_control(data):\n                    first=now()\n                elif r["a"][0]-first>=5*S:',
         '''                if not valid_control(data):
                    need("armed" not in data,"lost-baseline")
                    first=now()
                elif r["a"][0]-first>=5*S and fresh_arm(self):'''),
        ('                elapsed=(now()-data["t0"][0])/S',
         '''                if "restart32" not in data:
                    if self.fresh_signal.is_set() or (r["status"]=="REVOKED" and r["applied"]):
                        fresh_launch(self)
                    need(now()-data["t0"][0]<12*S,"no-durable-trigger")
                else:
                    fresh_sample(self)
                elapsed=(now()-data["t0"][0])/S''')]:
        src=lib.replace_once(src,old,new)
    compile(src,"collect.py","exec")
    files["collect.py"]=src
    return files


def evidence(d,run,point):
    """The first GET and its *first* completed stale-proof reconciliation matter."""
    proof=d["signed"][-2][2]
    na,grant=d["commits32"][-2]
    nr,rev=d["commits32"][-1]
    g=json.loads(grant["data"]["record"])
    z=json.loads(rev["data"]["record"])
    msg=proof["statement"]
    before,after=d["signed"][-2][:2]
    issued=base.ts(g["Issued"])
    expires=base.ts(g["Expires"])
    need(msg["status"]=="trusted" and msg["reason"].endswith(":renew") and
        msg["version"]==issued==point(before)[1] and expires==issued+3*S and
        g["State"]=="TRUSTED" and z["State"]=="REVOKED" and z["Version"]>g["Version"] and
        z["Generation"]==g["Generation"]+1 and g["Digest"]==proof["payload_sha256"]==d["selected"] and
        z["Digest"]==d["signed"][-1][2]["payload_sha256"],"not-a-renewal")
    need(len(d["commits32"])>=3 and d["signed"][0][2]["statement"]["reason"].endswith(":grant")
         and json.loads(d["commits32"][0][1]["data"]["record"])["Digest"] in
             {z["payload_sha256"] for _,_,z in d["signed"] if z["statement"]["reason"].endswith(":grant")},
         "no-initial-grant")
    accesses=[(x,y) for x,y,h in d["access"] if h==d["selected"]]
    need(len(accesses)==1 and point(d["armed"])[2]<=point(accesses[0][0])[0]<=before[0]
         and point(after)[2]<=point(accesses[0][1])[0]<=point(na)[0],"not-previously-read")
    previous=d["grant_reads"]
    need(1<=len(previous)<=12,"grant-window")
    terminal=d["terminal32"]
    end=point(na)[2]
    for reads,event,state in ([(s,grant,"TRUSTED") for s in previous]+[(run["withdrawal"],rev,"REVOKED")]):
        one,anchor,ch,two=reads
        if state=="REVOKED":
            need(end<=point(d["t0"])[0] and point(nr)[2]<=point(run["start"])[0],"not-before-withdrawal")
            end=point(run["original"]["after"])[2]
        for x,y in zip(reads,terminal):
            need(x["uid"]==y["uid"] and x["rv"] and end<=point(x["before"])[0]
                 and x["before"][2]<=point(x["after"])[0],"read-order")
            end=x["after"][2]
        need(one["uid"]==two["uid"]==event["uid"] and one["rv"]==two["rv"]==event["rv"]
             and one["data"]==two["data"]==event["data"],"wrong-durable-record")
        if state=="TRUSTED" and reads is not previous[-1]:
            continue
        data=ch["data"]
        stored=g if state=="TRUSTED" else z
        need(anchor["data"]=={"record":event["data"]["record"]} and
             data["generation"]==str(event["generation"]) and data["state"]==state and
             data["image"]==d["scope32"]["Image"] and data["backend"]=="B" and
             [data["workloadUID"],data["assessmentUID"]]==d["uids"] and
             data["decidedAt"]==stored["Decided"] and data["expiresAt"]==stored["Expires"] and
             data["operational"] in (("applied",) if state=="TRUSTED" else ("failed","applied")),"not-published")
    need(end<=point(run["first_stop"]["before"])[0],"late-withdrawal")
    first=run["requests"][0]
    fence=run["events"][0]
    consumed=point(first["end"]["after"])
    seen=point(fence[0])
    retry=point(run["stale"][0][0])
    need(first["seq"]==0 and point(run["child"]["after"])[2]<=point(first["begin"]["before"])[0]
         and first["write"][1]<=fence[1]["UTC"]<=seen[1]<=retry[1] and
         consumed[2]<=retry[0],"missing-first-cycle")
    upper=max(consumed[1],seen[1],retry[1],issued+retry[2]-before[0])+U
    need(upper<expires,"challenge-expired")
    return dict(first_read_age_ns=consumed[1]-issued,first_cycle_age_ns=retry[1]-issued,
        first_cycle_upper_age_ns=upper-issued,remaining_lower_ns=expires-upper,
        grant_to_withdrawal_ns=rev["post"][1]-issued,
        withdrawal_to_launch_ns=run["launch"][1]-rev["post"][1],
        launch_to_read_ns=consumed[1]-run["launch"][1],
        generation_before=g["Generation"],withdrawal_generation=z["Generation"],
        withdrawal_state_at_restart=run["withdrawal"][2]["data"]["operational"],
        signed_ttl_ns=expires-issued,previously_committed=True,challenge_intent="renew",
        challenge_sha256=d["selected"])



def traces(d,run,point):
    events=run["events"]
    reads=run["requests"]
    need(len(reads)==len(events)>=4,"incomplete-reconciliation")
    markers=d["fences"][-len(events):]
    need(len(markers)==len(events) and all(t==u and json.loads(text)==obj
         for (t,text),(u,obj) in zip(markers,events)),"fence-stream")
    # The first reconciliation may see a lagging deployment. A non-ready
    # marker alone never establishes convergence. The P14 barrier still
    # checks all ready markers and ownership; require a settled suffix.
    initial={p["rs"] for p in [s for s in d["api"] if s["b"][1]<d["t0"][1]][-1]["items"]}
    for i,((received,e),request) in enumerate(zip(events,reads)):
        need(e["Event"]=="trg31_scale_fence" and e["Deployment"]==d["uids"][0]
             and request["write"][1]<=e["UTC"]<=point(received)[1],"fence-binding")
        if i>=len(events)-2 or e["Ready"]:
            need(e["Ready"] is True and e["Live"]==0 and e["Generation"]==e["Observed"]>0
                 and initial<={s["UID"] for s in e["Sets"]} and all(
                    s["Generation"]==s["Observed"]>0 and s["Desired"]==0 and s["RV"]
                    for s in e["Sets"]),"unsettled")
    raw=run["instrument"]["transport.jsonl"]
    need(raw.endswith("\n"),"http-tail")
    paths={"/api/v1/namespaces/trg31-hc-a/configmaps/"+d["scope32"]["JournalName"],
           "/api/v1/namespaces/trg31-hc-u/configmaps/trg31-anchor",
           "/api/v1/namespaces/trg31-hc-u/configmaps/trg31-decision",
           "/api/v1/namespaces/trg31-hc-u/configmaps/trustgap-controlled-evidence",
           "/apis/trust.trustgap.io/v1alpha1/namespaces/trg31-hc-u/artifacttrustassessments/p14-work",
           "/apis/apps/v1/namespaces/trg31-hc-u/deployments/p14-work"}
    observed=set()
    writes=0
    for x in map(json.loads,raw.splitlines()):
        path=x["path"].split("?")[0]
        need(run["launch"][1]<=x["start_ns"]<=x["headers_ns"]<=run["second_stop"]["after"][1]
             and x["failed"] is False and x["code"]==200,"operator-http")
        if x["method"] in ("GET","LIST"):
            if x["method"]=="GET" and x["headers_ns"]<=reads[0]["begin"]["before"][1]:
                observed.add(path)
        else:
            need(x["method"]=="PUT" and path in {
                "/api/v1/namespaces/trg31-hc-u/configmaps/trg31-decision",
                "/apis/trust.trustgap.io/v1alpha1/namespaces/trg31-hc-u/artifacttrustassessments/p14-work/status"
            } and x["start_ns"]>=reads[0]["write"][1],"operator-write")
            writes+=1
    need(paths<=observed,"startup-reads")
    return writes


def old_controls():
    # Keep the 3.2 socket, scope, snapshot and shutdown validators. Explicit
    # differences: no technical predecessor; the pre-stop observation is the
    # independently signed withdrawal read, not an already extinct workload.
    import inspect
    def derive(fn,pin,before,after):
        need(sha(Path(inspect.getsourcefile(fn)).read_bytes())==pin,"reader-drift")
        src=inspect.getsource(fn)
        need(src.count(before)==1,"reader-anchor")
        env=fn.__globals__.copy()
        exec(compile(src.replace(before,after),"<fresh-control>","exec"),env)
        return env[fn.__name__]
    quiet=derive(v2.quiet_proof,"f7b92e2d1e3ffc2c50c7014452532828906c7c4cc3ff2b915e485f64a8ea91f3",
           'need(run["previous"]==[PREVIOUS,V1_RAW,V1_RESULT],"previous")',
           'need(d["plan"]["attempt"]=="v32fresh01" and d["plan"]["retry_of"] is None,"fresh-scope")')
    snapshots=derive(v1.observations,"087563b8a6d881aebf308a73ca0f036e08cbe0f7b25ec26df65abd247336f867",
           'points[0]["journal_after"]["after"][2]<=run["first_stop"]["before"][0]',
           'run["requests"][0]["end"]["after"][2]<=points[0]["journal"]["before"][0]')
    return quiet,snapshots


def proof(d,instance):
    run=d["restart32"]
    need(not run["errors"] and run["binary"]==d["binary"]==BINARY,"incident")
    offsets=[]
    def point(p):
        t=base.point(p)
        offsets.extend((t-p[0],t-p[2]))
        return p
    point(d["controller_clock"][-1])
    old,child,end=(run[k] for k in ("original","child","final"))
    for proc in (old,child,end):
        need(proc["pod"]==instance and proc["boot"]==old["boot"] and proc["parent"]==old["parent"]>0
             and proc["state"] not in ("X","Z") and proc["ticks"]>0 and proc["pid"]>0,"process")
    need(old["pid"]!=child["pid"]==end["pid"] and old["ticks"]<child["ticks"]==end["ticks"]
         and end["cpu"]>=child["cpu"] and re.fullmatch(r.UUID,old["boot"]),"new-process")
    first,second=run["first_stop"],run["second_stop"]
    for stop in (first,second):
        need(stop["alive"] is True and stop["rc"] in (0,-15) and stop["drained"] is True and
             not stop.get("forced"),"stop")
    sequence=[run["start"],old["before"],old["after"],first["before"],first["after"],run["launch"],
              child["before"],child["after"],end["before"],end["after"],second["before"],second["after"],run["finish"]]
    pts=list(map(point,sequence))
    need(all(a[2]<=b[0] and a[1]<=b[1] for a,b in zip(pts,pts[1:])),"process-order")
    commit=d["commits32"][-1][1]
    stale=d["signed"][-2][2]
    fields=dict(instance=instance,pid=child["pid"],ticks=child["ticks"],verdict=commit["record_sha256"],
                challenge=stale["payload_sha256"],binary=run["binary"],scope=commit["scope_sha256"])
    pk=base.Ed25519PublicKey.from_public_bytes(base.decode(d["scope32"]["PublicKeyB64"]))
    pk.verify(base.decode(run["key_receipt"]),b"TRG32/restart/v1\n"+pack(fields))
    repeated=v1.read_challenge(run,stale,point)
    for received,digest in run["stale"]:
        need(re.fullmatch(r"[a-f0-9]{64}",digest) and point(received)[0]>=child["before"][0],"retry-log")
    writes=traces(d,run,point)
    quiet,snapshots=old_controls()
    q=quiet(d)
    snapshots(d,run,point)
    metrics=evidence(d,run,point)
    span=max(offsets)-min(offsets)
    need(span<=U,"restart-drift")
    metrics.update(same_pod=True,restarted=True,completed_loops=q["completed_loops"],
             quiet_ns=q["quiet_ns"],retry_to_stop_ns=q["retry_to_stop_ns"],
             journal_after_fence=q["journal_after_fence"],restart_clock_span_ns=span,
             follow_gets=len(run["requests"])-1,post_restart_writes=writes,reused_socket=repeated,
             restart_snapshots=len(run["snapshots"]),first_fence_ready=run["events"][0][1]["Ready"])
    return metrics


isolated=r.module(HERE.parent/"restart.py","fresh_private")
isolated.STRATUM,isolated.ATTEMPT=STRATUM,ATTEMPT
isolated.identity,isolated.code=identity,code
render,receipt,cleanup,reader=isolated.render,isolated.receipt,isolated.cleanup,isolated.reader
original_unpack=isolated.unpack


def unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root):
    verifier,old,d,result=original_unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    if result["status"]!="invalid":
        v3.clock_proof(old,d,result)
    return verifier,old,d,result


isolated.unpack=unpack


def verify(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root=r.context.AKS):
    args=(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    validator,old,d,result=unpack(*args)
    reversal=v1.favorable_reversal(d)
    run=d.get("restart32",{})
    if "child" in run:
        reversal|=any(s["a"][0]>=run["child"]["after"][2] and
                      (s["status"]=="TRUSTED" or s["desired"]>0) for s in d["api"])
    out=dict(unit=unit,stratum=STRATUM,counts_towards_p14=False,extra_control=True,
             status=result["status"],restart_collection=result.get("restart_collection"),
             restart_test="FAIL" if reversal else "INCONCLUSIVE",
             restart_reason="observed_reversal" if reversal else "incomplete",
             raw_sha256=sha(a["raw.json.gz"]),result_sha256=sha(a["result.json"]))
    if result["status"]=="invalid" or reversal:
        return out
    out.update(validator.verify(*args),**v3.clock_proof(old,d,result))
    if out["replacement_test"]!="PASS" or result.get("restart_collection")!="recorded":
        return out
    try:
        extra=proof(d,old.read(a["opening.json"])["instance"])
    except Exception as exc:
        detail=str(exc)
        out["restart_reason"]=detail if isinstance(exc,ValueError) and re.fullmatch(r"[a-z-]{1,48}",detail) else "unverified"
        return out
    out.update(extra,restart_test="PASS",restart_reason="fresh-first-cycle")
    return out


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--aks-root",type=Path,default=r.context.AKS)
    for name in ("image-sha","operator-sha","cluster-uid","namespace-uid"):
        parser.add_argument("--"+name,required=True)
    opt,tail=parser.parse_known_args()
    result=render(opt.aks_root,opt.image_sha,opt.operator_sha,opt.cluster_uid,opt.namespace_uid,tail,sys.stdin.buffer.read())
    print(json.dumps(result,separators=(",",":")))
