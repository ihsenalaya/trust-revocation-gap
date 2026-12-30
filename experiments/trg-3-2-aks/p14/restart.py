"""Separate off-matrix restart control. Rendering and replay never contact a cluster."""
import argparse
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import render32 as r
import audit32 as base

STRATUM="p1432-restart-replay-v1"
UNIT="p4-b01-default"
IMAGE="6835027052236d684984b1ebf363e88e4c4f31fafe46fe4862d8a4a2a96433dd"
BINARY="0395d419c5b9d38d62e948b9279311defb2437516483afccc3a3c45d0068a234"
ATTEMPT=r"v32restart(?:0[1-9]|[1-9][0-9])"
S=10**9
NEAR=5_000_000
need=base.need
sha=base.sha


def pack(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def identity(unit,attempt,image,binary,retry):
    need(unit==UNIT and re.fullmatch(ATTEMPT,attempt) and image==IMAGE and binary==BINARY,"restart-scope")
    n=int(attempt[-2:])
    need(retry==(None if n==1 else f"v32restart{n-1:02d}"),"restart-chain")


def code(lib,binary):
    files=r.code(lib,binary)
    runtime=(HERE/"restart_runtime.py").read_text(encoding="utf-8")
    collect=files["collect.py"]
    for old,new in [
        ("class Trial:",runtime+"\n\nclass Trial:"),
        ("                a=stamp()\n                with instance.lock:\n                    current=instance.latest",
         '                if hasattr(instance,"replay_gate"):\n'
         '                    return restart_answer(instance,self)\n'
         '                a=stamp()\n                with instance.lock:\n                    current=instance.latest'),
        ("self.proc=start32(self,signing_key,binary,env)",
         "self.restart_args=(signing_key,binary,dict(env))\n        self.proc=start32(self,signing_key,binary,env)"),
        ("        result=trial.run()", '        result=trial.run()\n'
         '        result["restart_collection"]=restart_control(trial,result)')]:
        collect=lib.replace_once(collect,old,new)
    compile(collect,"collect.py","exec")
    files["collect.py"]=collect
    return files


def render(root,image,binary,cluster,ns,tail,stdin):
    lib,_=r.parent(root)
    bundle=r.render(root,image,binary,cluster,ns,tail,stdin)
    cfg,=[x for x in bundle["items"] if x["kind"]=="ConfigMap" and x["metadata"]["namespace"]=="trg-q1"]
    p=json.loads(cfg["data"]["input.json"])
    identity(p["unit"],p["attempt"],image,binary,p["retry_of"])
    need(p["version"]==r.STRATUM and p["fixed_binary"]==BINARY and cfg["immutable"] is True,"base")
    files=code(lib,binary)
    p.update(version=STRATUM,scripts={k:sha(v.encode()) for k,v in files.items()})
    cfg["data"]={**files,"input.json":pack(p).decode()}
    return bundle


def reader():
    # A fresh isolated instance of the unmodified reader, with only the exact
    # script reconstruction and stratum changed. Imported audit32 is untouched.
    mod=r.module(HERE/"audit32.py","restart_native_audit")
    mod.r=SimpleNamespace(**dict(vars(r),code=code,STRATUM=STRATUM,ATTEMPT=ATTEMPT))
    return mod


def unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root):
    verifier=reader()
    args=(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    old,_,d,result=verifier.unpack(*args)
    identity(unit,attempt,image_sha,operator_sha,d["plan"]["retry_of"])
    need(re.fullmatch(r.UUID,cluster_uid) and re.fullmatch(r.UUID,namespace_uid) and
         cluster_uid!=namespace_uid,"namespace-uid")
    return verifier,old,d,result


def observations(d,run,point):
    points=run["snapshots"]
    need(len(points)>=5,"read-count")
    order=("journal","anchor","public","assessment","deployment","source","policy","journal_after")
    before={k:v for k,v in zip(("journal","anchor","public","journal_after"),d["terminal32"])}
    latest=d["commits32"][-1][1]
    rev=latest["data"]
    cfg=d["scope32"]
    dep,ata=d["uids"]
    previous=point(run["original"]["after"])[2]
    targets={"trg31.io/target":"p14-work"}
    registered=None
    for sample in points:
        need(set(sample)==set(order),"read-objects")
        for name in order:
            row=sample[name]
            need(row["uid"] and row["rv"] and previous<=point(row["before"])[0] and
                 row["before"][2]<=point(row["after"])[0],"read-time")
            previous=row["after"][2]
            if name in before:
                need(all(row[k]==before[name][k] for k in ("uid","rv","data")),"scope-changed")
        one,two=sample["journal"],sample["journal_after"]
        need(one["uid"]==two["uid"]==cfg["JournalUID"] and one["rv"]==two["rv"]==latest["rv"] and
             one["data"]==two["data"]==rev and sample["anchor"]["data"]=={"record":rev["record"]},
             "journal-changed")
        ch=sample["public"]["data"]
        need(ch["state"]=="REVOKED" and ch["operational"]=="applied","channel")
        plan=sample["deployment"]
        status=sample["assessment"]
        need(plan["uid"]==dep and plan["desired"]==0 and plan["scaled"]=="true" and
             plan["observed"]==plan["generation"]>0,"deployment")
        cond,=status["conditions"]
        need(status["uid"]==ata and status["generation"]==status["observed"]==cond["observedGeneration"]>0
             and status["state"]=="REVOKED" and status["action"]=="evict" and cond["type"]=="TRG31Applied"
             and cond["status"]=="True" and cond["reason"]=="APIReconciliation" and
             cond["message"]=="generation="+ch["generation"]+" operational=applied","assessment")
        source=sample["source"]
        need(source["uid"]==d["source_uid"] and source["immutable"] is True and source["data"]==dict(
             baseURL="http://127.0.0.1:18773",trustedPublicKeyB64=cfg["SourceKeyB64"]),"source")
        np=sample["policy"]
        owner,=np["owners"]
        spec=np["spec"]
        need(np["uid"]==sample["anchor"]["policy_uid"] and owner["controller"] is True and
             owner["uid"]==ata and owner["kind"]=="ArtifactTrustAssessment" and owner["name"]=="p14-work"
             and owner["apiVersion"]=="trust.trustgap.io/v1alpha1" and
             spec["podSelector"]==dict(matchLabels=targets) and
             sorted(spec["policyTypes"])==["Egress","Ingress"] and not spec.get("ingress") and
             not spec.get("egress"),"policy")
        invariant={k:sample[k]["uid"] for k in order}
        if registered is None: registered=invariant
        need(invariant==registered,"object-replacement")
    need(points[0]["journal_after"]["after"][2]<=run["first_stop"]["before"][0] and
         points[-2]["journal"]["before"][0]>=run["requests"][-1]["end"]["after"][2] and
         points[1]["journal"]["before"][0]>=run["requests"][0]["end"]["after"][2] and
         points[-2]["journal_after"]["after"][2]<=run["final"]["before"][0] and
         points[-1]["journal"]["before"][0]>=run["second_stop"]["after"][2] and
         points[-1]["journal_after"]["after"][2]<=run["finish"][0],"brackets")


def read_challenge(run,stale,point):
    reads=run["requests"]
    need(len(reads)>=2,"reads")
    child=run["child"]
    previous=child["after"][2]
    for i,request in enumerate(reads):
        start=request["begin"]
        end=request["end"]
        need(request["seq"]==i and request["server"]==18773 and 0<request["port"]<65536 and
             request["payload"]==stale["payload_sha256"] and request["response_sha256"]==sha(pack(stale))
             and request["bytes"]==len(pack(stale)),"served-bytes")
        for field in (start["before"],start["after"],request["write"],request["sent"],end["before"],end["after"]):
            s=point(field)
            need(previous<=s[0],"http-order")
            previous=s[2]
        need(start["pid"]==end["pid"]==child["pid"] and start["ticks"]==end["ticks"]==child["ticks"] and
             start["inode"]==end["inode"]>0 and start["fd"]==end["fd"]>=0 and request["acked"]==end["rx"]==0 and
             end["after"][2]-start["before"][0]<=2*S,"consumption")
    need(previous<=run["final"]["before"][0] and
         run["final"]["before"][0]-reads[0]["end"]["after"][2]>=5*S,"follow")
    return sum((a["port"],a["end"]["inode"])==(b["port"],b["begin"]["inode"])
               for a,b in zip(reads,reads[1:]))


def traces(d,run,point):
    requests=run["requests"]
    ready=[]
    sets={p["rs"] for p in [s for s in d["api"] if s["b"][1]<d["t0"][1]][-1]["items"]}
    for received,e in run["events"]:
        need(e.get("Event")=="trg31_scale_fence" and e["Deployment"]==d["uids"][0] and
             e["Generation"]==e["Observed"]>0 and e["Ready"] is True and e["Live"]==0 and
             sets<={v["UID"] for v in e["Sets"]} and all(v["Generation"]==v["Observed"]>0 and
             v["Desired"]==0 and v["RV"] for v in e["Sets"]),"restart-fence")
        need(requests[0]["write"][1]<=e["UTC"]<=point(received)[1] and
             (not ready or ready[-1]<e["UTC"]),"restart-fence-time")
        ready.append(e["UTC"])
    # The unmodified operator checks its external high-water mark, calls
    # appraise, then enforces the inherited zero-replica decision on every loop.
    need(len(ready)==len(requests) and all(q["write"][1]<=f and
         (i+1==len(requests) or f<=requests[i+1]["begin"]["before"][1])
         for i,(q,f) in enumerate(zip(requests,ready))),"unfinished-cycle")
    transport=run["instrument"]["transport.jsonl"]
    need(transport.endswith("\n"),"transport-truncation")
    records=[json.loads(line) for line in transport.splitlines()]
    names=("/configmaps/trg31-anchor","/configmaps/trg31-decision",
           "/configmaps/"+d["scope32"]["JournalName"],"/configmaps/trustgap-controlled-evidence",
           "/artifacttrustassessments/p14-work","/deployments/p14-work")
    first=requests[0]["begin"]["before"][1]
    seen=set()
    for rec in records:
        path=rec["path"].split("?")[0]
        if rec["method"] not in ("GET","LIST"):
            need(rec["method"]=="PUT" and path.endswith("/artifacttrustassessments/p14-work/status")
                 and rec["code"]==200 and not rec["failed"],"unexpected-write")
        for suffix in names:
            if not path.endswith(suffix):continue
            ns="trg31-hc-a" if suffix==names[2] else "trg31-hc-u"
            need(path.endswith("/namespaces/"+ns+suffix) and rec["method"]=="GET" and not rec["failed"]
                 and rec["code"]==200 and run["launch"][1]<=rec["start_ns"]<=rec["headers_ns"]
                 <=run["second_stop"]["after"][1],"operator-read")
            if rec["headers_ns"]<=first:
                seen.add(suffix)
    need(seen==set(names),"missing-operator-reads")
    return len(ready)


def restart_proof(d,instance):
    run=d["restart32"]
    need(not run["errors"] and run["binary"]==d["binary"]==BINARY,"incident")
    offsets=[]
    def point(v):
        t=base.point(v)
        offsets.extend((t-v[0],t-v[2]))
        return v
    point(d["controller_clock"][-1])
    old,child,end=(run[k] for k in ("original","child","final"))
    for proc in (old,child,end):
        need(proc["pod"]==instance and proc["boot"]==old["boot"] and proc["parent"]==old["parent"]>0 and
             proc["state"] not in ("X","Z") and proc["ticks"]>0 and proc["pid"]>0,"process")
    need(old["pid"]!=child["pid"]==end["pid"] and old["ticks"]<child["ticks"]==end["ticks"]
         and end["cpu"]>=child["cpu"] and re.fullmatch(r.UUID,old["boot"]),"restart-identity")
    first,second=run["first_stop"],run["second_stop"]
    for stop in (first,second):
        need(stop["alive"] is True and stop["rc"] in (0,-15) and stop["drained"] is True and
             not stop.get("forced"),"stop")
    sequence=[run["start"],old["before"],old["after"],first["before"],first["after"],run["launch"],
              child["before"],child["after"],end["before"],end["after"],second["before"],second["after"],run["finish"]]
    timing=[point(v) for v in sequence]
    need(d["terminal32"][-1]["after"][2]<=timing[0][0] and
         all(a[2]<=b[0] and a[1]<=b[1] for a,b in zip(timing,timing[1:])),"restart-order")
    stale=d["signed"][-2][2]
    rec=d["commits32"][-1][1]
    need(stale["statement"]["status"]=="trusted" and
         stale["statement"]["version"]+3*S<run["launch"][1] and
         stale["statement"]["version"]<d["signed"][-1][2]["statement"]["version"],"not-obsolete")
    fields=dict(instance=instance,pid=child["pid"],ticks=child["ticks"],verdict=rec["record_sha256"],
                challenge=stale["payload_sha256"],binary=run["binary"],scope=rec["scope_sha256"])
    pk=base.Ed25519PublicKey.from_public_bytes(base.decode(d["scope32"]["PublicKeyB64"]))
    pk.verify(base.decode(run["key_receipt"]),b"TRG32/restart/v1\n"+pack(fields))
    repeated=read_challenge(run,stale,point)
    observations(d,run,point)
    ready=traces(d,run,point)
    for received,digest in run["stale"]:
        need(re.fullmatch("[a-f0-9]{64}",digest) and point(received)[0]>=child["before"][0],"retry-log")
    need(max(offsets)-min(offsets)<=NEAR,"restart-drift")
    return dict(restart_test="PASS",restart_reason="verified",same_pod=True,
                stale_gets=len(run["requests"]),reused_socket=repeated,
                restart_fences=ready,retry_markers=len(run["stale"]),restart_snapshots=len(run["snapshots"]),
                stale_evidence_sha256=stale["payload_sha256"],stale_last_issued=True,
                stale_previously_read=any(x[2]==stale["payload_sha256"] for x in d["access"]),
                stale_previously_committed=any(json.loads(e[1]["data"]["record"])["Digest"]==stale["payload_sha256"]
                                               for e in d["commits32"][:-1]),
                restart_clock_span_ns=max(offsets)-min(offsets),restart_exit_codes=[first["rc"],second["rc"]],
                restart_to_first_read_ns=run["requests"][0]["end"]["after"][1]-run["launch"][1],
                restart_follow_ns=end["before"][0]-run["requests"][0]["end"]["after"][2])

def favorable_reversal(d):
    # A positive observation of a changed permission always takes precedence
    # over incomplete instrumentation. Never infer a grant from a gap.
    run=d.get("restart32",{})
    for sample in run.get("snapshots",[]):
        public=sample.get("public",{}).get("data",{})
        ata=sample.get("assessment",{})
        dep=sample.get("deployment",{})
        if (public.get("state")=="TRUSTED" and public.get("assessmentUID")==d["uids"][1] and
                public.get("workloadUID")==d["uids"][0]) or (
                ata.get("uid")==d["uids"][1] and ata.get("state")=="TRUSTED") or (
                dep.get("uid")==d["uids"][0] and (dep.get("desired") or 0)>0):
            return True
        for key in ("journal","journal_after","anchor"):
            body=sample.get(key,{}).get("data",{}).get("record")
            if body:
                x=json.loads(body)
                if (x["State"]=="TRUSTED" and x["Binding"]["WorkloadUID"]==d["uids"][0] and
                        x["Binding"]["AssessmentUID"]==d["uids"][1]):
                    return True
    for _,marker in run.get("events",[]):
        if marker.get("event")=="trg31_decision" and marker.get("state")=="TRUSTED":
            return True
        if marker.get("event")=="trg32_journal_commit" and json.loads(marker["data"]["record"])["State"]=="TRUSTED":
            return True
    return False


def verify(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root=r.context.AKS):
    args=(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    validator,old,d,result=unpack(*args)
    summary=validator.verify(*args)
    need(result.get("restart_collection") in (None,"recorded","incident","skipped"),"invalid-terminal")
    summary.update(extra_control=True,counts_towards_p14=False,restart_test="INCONCLUSIVE",
                   restart_reason="incomplete",restart_collection=result.get("restart_collection"))
    if favorable_reversal(d):
        summary.update(restart_test="FAIL",restart_reason="observed_reversal")
    elif summary["replacement_test"]!="PASS":
        summary.update(restart_reason="base_not_passed")
    elif result.get("restart_collection")=="recorded":
        try:
            proof=restart_proof(d,old.read(a["opening.json"])["instance"])
        except Exception as exc:
            detail=str(exc)
            summary["restart_reason"]=(detail if isinstance(exc,ValueError) and
                re.fullmatch("[a-z][a-z-]{0,40}",detail) else "unverified")
        else:
            summary.update(proof)
    return summary


def receipt(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root=r.context.AKS):
    args=(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    validator,_,_,_=unpack(*args)
    return validator.receipt(*args)


def cleanup(receipt,aks_root=r.context.AKS):
    need(receipt["unit"]==UNIT and re.fullmatch(ATTEMPT,receipt["attempt"]),"foreign-attempt")
    return reader().cleanup(receipt,aks_root)


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--aks-root",type=Path,default=r.context.AKS)
    for name in ("image-sha","operator-sha","cluster-uid","namespace-uid"):
        parser.add_argument("--"+name,required=True)
    opt,tail=parser.parse_known_args()
    result=render(opt.aks_root,opt.image_sha,opt.operator_sha,opt.cluster_uid,opt.namespace_uid,tail,sys.stdin.buffer.read())
    print(json.dumps(result,separators=(",",":")))
