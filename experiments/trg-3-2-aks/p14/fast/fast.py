"""Independent single-use P14 challenge with explicitly bounded drain handling."""
import argparse
import inspect
import json
from pathlib import Path
import re
import sys
import types

HERE=Path(__file__).resolve().parent
P=HERE.parent
sys.path.insert(0,str(HERE))
sys.path.insert(0,str(P/"fresh"))
import fresh
import context_fast

r,need,sha,pack=fresh.r,fresh.need,fresh.sha,fresh.pack
STRATUM="p1432-fast-drain-v1"
ATTEMPT="v32fast01"
UNIT=fresh.UNIT
BINARY="1e0eac411485a7332e9b5000f06cb51d989b5ee74ced39beabb2c8239cac7a7f"
IMAGE="6bac8cee63aeac489a1bb37eeb08889b5a2f031955a657573232c5a6540c9c65"
S=fresh.S
U=fresh.U
CONTEXT="d092a8db08044f4bc1cbaf662a3f456b1379bfc78c26e81bf39c3a2399ee5cb4"


def identity(unit,attempt,image,binary,retry):
    need(re.fullmatch("[0-9a-f]{64}",IMAGE) and re.fullmatch("[0-9a-f]{64}",BINARY)
         and (unit,attempt,image,binary,retry)==(UNIT,ATTEMPT,IMAGE,BINARY,None),"fast-scope")


def code(lib,binary):
    need(binary==BINARY,"image-binary")
    source=fresh.code(lib,fresh.BINARY)
    s=source["collect.py"]
    need(sha(s.encode())=="b7eb6da2afaf833a1149bacfbfd795ca1b711f2ae080a79cbfe2ce04853560d7","fresh-parent")
    for before,after in [
      (fresh.BINARY,binary),
      ('        run["launch"]=stamp()',
       '''        initial=[x for x in t.data["api"] if x["b"][1]<t.data["t0"][1]][-1]["items"]
        rs,={p["rs"] for p in initial}
        keys=[*t.data["uids"],rs,*sorted(x["uid"] for x in initial)]
        need(len(keys)==len(set(keys))==5 and all(re.fullmatch("[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}",v)
             for v in keys) and all(x["running"] and x["ready"] and not x["deleting"] for x in initial),"fast-origin")
        run["fast_origin"]=keys
        run["fast_events"]=[]
        env["TRG32_FAST_ORIGIN"]=",".join(keys)
        run["launch"]=stamp()'''),
      ('                if line.strip().startswith(b"{") and any(k in line for k in',
       '''                if line.strip().startswith(b"{") and b"trg32_fast" in line:
                    run["fast_events"].append([when,json.loads(line)])
                if line.strip().startswith(b"{") and any(k in line for k in'''),
      ('deleting=bool(m.get("deletionTimestamp")),phase=',
       '''deleting=bool(m.get("deletionTimestamp")),delete_at=m.get("deletionTimestamp"),
                 deletion_grace=m.get("deletionGracePeriodSeconds"),pod_rv=m["resourceVersion"],phase=''' )]:
        s=lib.replace_once(s,before,after)
    compile(s,"collect.py","exec")
    source["collect.py"]=s
    return source


def render(root,image,binary,cluster,ns,tail,stdin):
    lib,_=r.parent(root)
    bundle=r.render(root,image,binary,cluster,ns,tail,stdin)
    cfg,=[x for x in bundle["items"] if x["kind"]=="ConfigMap" and x["metadata"]["namespace"]=="trg-q1"]
    pod,=[x for x in bundle["items"] if x["kind"]=="Pod" and x["metadata"]["namespace"]=="trg-q1"]
    plan=json.loads(cfg["data"]["input.json"])
    identity(plan["unit"],plan["attempt"],image,binary,plan["retry_of"])
    need(plan["collector_image"]==pod["spec"]["containers"][0]["image"]==plan["registry"]+"/trg/p1432@sha256:"+image
         and plan["version"]==r.STRATUM and cfg["immutable"] is True,"base")
    need(context_fast.materialize(root,None)==CONTEXT,"fast-context")
    files=code(lib,binary)
    plan.update(version=STRATUM,scripts={k:sha(v.encode()) for k,v in files.items()},build_inputs=CONTEXT,
                collector_image=plan["registry"]+"/trg/p1432fast@sha256:"+image)
    cfg["data"]={**files,"input.json":pack(plan).decode()}
    pod["spec"]["containers"][0]["image"]=plan["collector_image"]
    return bundle


def source_module(path,pin,edits):
    body=path.read_bytes()
    need(sha(body)==pin,"source-drift")
    s=body.decode()
    for before,after in edits:
        need(s.count(before)==1,"reader-overlay")
        s=s.replace(before,after)
    mod=types.ModuleType("fast_"+path.stem)
    mod.__file__=str(path)
    exec(compile(s,str(path),"exec"),mod.__dict__)
    return mod


def reader():
    mod=source_module(P/"audit32.py","9f9df739cf0ed04f9fb3264188dcd4296fd8d8a9ca5f763c43e7da38f825a2f8",
                      [("/trg/p1432@sha256:","/trg/p1432fast@sha256:")])
    mod.r=types.SimpleNamespace(**dict(vars(r),code=code,STRATUM=STRATUM,ATTEMPT=ATTEMPT,context=context_fast))
    return mod


def unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root):
    verifier=reader()
    old,_,d,result=verifier.unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    identity(unit,attempt,image_sha,operator_sha,d["plan"]["retry_of"])
    need(re.fullmatch(r.UUID,cluster_uid) and re.fullmatch(r.UUID,namespace_uid) and
         cluster_uid!=namespace_uid and d["plan"]["build_inputs"]==CONTEXT,"lineage")
    if result["status"]!="invalid":
        fresh.v3.clock_proof(old,d,result)
    return verifier,old,d,result


def receipt(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root=r.context.AKS):
    args=(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    validator,_,_,_=unpack(*args)
    return validator.receipt(*args)


def cleanup(receipt,aks_root=r.context.AKS):
    need(receipt["unit"]==UNIT and receipt["attempt"]==ATTEMPT,"foreign-attempt")
    return reader().cleanup(receipt,aks_root)


def lifecycle():
    """Only 'operational' and its RV can move, on the same REVOKED binding."""
    return source_module(P/"restart.py","087563b8a6d881aebf308a73ca0f036e08cbe0f7b25ec26df65abd247336f867",[
      ('    registered=None','    registered=None\n    applied=False'),
      ('            if name in before:', '            if name in before and name!="public":'),
      ('        need(ch["state"]=="REVOKED" and ch["operational"]=="applied","channel")',
       '''        op=ch["operational"]
        final=before["public"]
        need(ch["state"]=="REVOKED" and final["data"]["operational"]=="applied" and
             op in ("pending","applied") and sample["public"]["uid"]==final["uid"]
             and ch==dict(final["data"],operational=op),"channel")
        if applied: need(op=="applied","channel-regression")
        if op=="applied":
            applied=True
            need(sample["public"]["rv"]==final["rv"],"applied-drift")
        if sample is points[-1]: need(applied,"unconfirmed")'''),
      ('cond["status"]=="True"','cond["status"]==str(op=="applied")'),
      ('+" operational=applied"','+" operational="+op'),
      ('points[0]["journal_after"]["after"][2]<=run["first_stop"]["before"][0]',
       'run["requests"][0]["end"]["after"][2]<=points[0]["journal"]["before"][0]')
    ]).observations


def challenge(allow_pending):
    # Strict and phase-aware readers run against the same immutable bytes.
    mod=source_module(P/"fresh/fresh.py","0492a153e601dbd12c24829b6b36e794394e0d07ae778dc180c5667fc8b3489c",[
        ('d["plan"]["attempt"]=="v32fresh01"','d["plan"]["attempt"]=="v32fast01"')])
    mod.BINARY=BINARY
    mod.IMAGE=IMAGE
    mod.STRATUM=STRATUM
    mod.ATTEMPT=ATTEMPT
    mod.unpack=unpack
    if allow_pending:
        quiet,_=mod.old_controls()
        snapshots=lifecycle()
        mod.old_controls=lambda:(quiet,snapshots)
    return mod


def drain_proof(d):
    """Run only after native dual-copy, signatures, P14, clock and restart checks."""
    q=d["restart32"]
    t=d["t0"][1]
    end=d["commit"][1]
    old=[s for s in d["api"] if s["b"][1]<t][-1]["items"]
    initial={p["uid"] for p in old}
    rs,={p["rs"] for p in old}
    node,={p["node"] for p in old}
    need(len(initial)==2 and q["fast_origin"]==[*d["uids"],rs,*sorted(initial)],"origin")
    rev=d["commits32"][-1][1]
    points=[]
    def point(p):
        u=fresh.base.point(p)
        points.extend((u-p[0],u-p[2]))
        return u
    point(d["controller_clock"][-1])
    post=[row for row in d["api"] if row["a"][1]>=t]
    need(post,"no-api")
    # Keep object deletion, actual running instances and stable absence separate.
    for row in post:
        need(all(p["uid"] in initial and p["rs"]==rs and p["pod_rv"] and
             p["deleting"]==bool(p["delete_at"]) for p in row["items"]),"api-scope")
    deleting=[row for row in post if row["items"] and all(p["deleting"] for p in row["items"])]
    need(deleting,"no-termination")
    empty=next(i for i,row in enumerate(post) if not row["items"])
    need(empty>0 and not any(row["items"] for row in post[empty:]),"reappearance")
    ata=next(x for x in post if x["status"]=="REVOKED" and x["applied"])
    need(ata["desired"]==0 and ata["action"]=="evict","ata")
    def span(a,b):
        need(a<=b,"bounds")
        return [a-end,b-t]
    def cessation(key):
        frames=[x[key] for x in d["nodes"][node]["frames"] if x[key][0][1]>=t+U]
        need(all(not x[3] for x in frames),"sensor")
        i=next(i for i,x in enumerate(frames) if not any(p["running"] for p in x[2]))
        need(i>0 and all(not any(p["running"] for p in x[2]) for x in frames[i:]),"sensor-regression")
        return span(frames[i-1][0][1]-U,frames[i][1][1]+U)
    original=[json.loads(line) for line in d["instrument"]["transport.jsonl"].splitlines() if line.strip()]
    patch,=[x for x in original if x["method"]=="PATCH" and x["path"].endswith("/deployments/p14-work")
            and x["code"]==200 and x["start_ns"]>=end and not x["failed"]]
    records=list(map(json.loads,q["instrument"]["transport.jsonl"].splitlines()))
    path="/api/v1/namespaces/trg31-hc-u/configmaps/trg31-decision"
    updates=[x for x in records if x["method"]=="PUT" and x["path"].split("?")[0]==path]
    need(len(updates)==2 and all(r["code"]==200 and not r["failed"] for r in updates),"channel-writes")
    stages=[]
    hints=[]
    expected_until=None
    last=point(q["launch"])
    for stamp,e in q["fast_events"]:
        at=point(e["sample"])
        need(last<=at<=point(stamp) and e["event"]=="trg32_fast" and e["generation"]==rev["generation"],"trace")
        last=at
        if e["kind"]=="hint":
            start=point(e["pre"])
            need(stages and stages[-1]["operational"]=="pending" and expected_until is not None
                and expected_until<=start<=at and start<expected_until+3*S and
                e["resource_version"] and e["result"] in ("observed","empty")
                and (e["count"]==0)==(e["result"]=="empty") and
                (not hints or start-hints[-1]["sample"][1]>=250_000_000-U),"probe")
            calls=[x for x in records if x["method"] in ("LIST","GET") and
                   x["path"].split("?")[0]=="/api/v1/namespaces/trg31-hc-u/pods" and
                   start<=x["start_ns"]<=x["headers_ns"]<=at]
            need(len(calls)==1,"probe-evidence")
            hints.append(e)
            continue
        need(e["kind"]=="published" and e["journal_rv"]==rev["rv"] and e["channel_rv"] and e["status_ok"] is True,
             "publication")
        i=len(stages)
        barrier=q["events"][i][1]
        need(barrier["Ready"] is True and barrier["Live"]==0 and
             barrier["UTC"]<=at<=q["stale"][i][0][1],"unready")
        if e["operational"]=="pending":
            proof=e["drain"]
            need(proof and (not stages or stages[-1]["operational"]=="pending") and
                 proof["Generation"]==e["generation"] and proof["JournalRV"]==rev["rv"] and
                 [proof["Deployment"],proof["Assessment"]]==d["uids"] and proof["RS"]==rs and
                 proof["DeploymentGeneration"]==proof["Observed"]==barrier["Generation"] and
                 proof["Until"]==max(p["DeleteAt"] for p in proof["Pods"]),"pending")
            pods=proof["Pods"]
            need(0<len(pods)==len({p["UID"] for p in pods})<=2,"pod-count")
            for p in pods:
                need(p["UID"] in initial and p["Owner"]==rs and p["RV"] and p["Grace"]==30
                     and any(x["uid"]==p["UID"] and x["deletion_grace"]==p["Grace"] and
                       fresh.base.ts(x["delete_at"])==p["DeleteAt"] for a in deleting for x in a["items"]),
                     "untracked-pod")
            expected_until=proof["Until"]
        else:
            need(e["operational"]=="applied" and e["drain"] is None,"action-failed")
        stages.append(e)
    need(len(stages)==len(q["requests"]) and len(hints)<=12 and max(points)-min(points)<=U,"coverage")
    count=sum(x["operational"]=="pending" for x in stages)
    need(0<count<len(stages) and stages[0]["channel_rv"]!=stages[-1]["channel_rv"]==d["terminal32"][2]["rv"]
        and all(x["channel_rv"]==stages[0 if i<count else -1]["channel_rv"] for i,x in enumerate(stages)),"phase")
    for pos,u in zip((0,count),updates):
        need(q["requests"][pos]["write"][1]<=u["start_ns"]<=u["headers_ns"]<=stages[pos]["sample"][1],"publication-time")
    need(any(x["public"]["data"]["operational"]=="pending" for x in q["snapshots"]),"pending-not-observed")
    lo=post[empty-1]["a"][1]
    hi=post[empty]["b"][1]
    applied=updates[-1]
    need(lo<=applied["headers_ns"] and (not hints or hints[-1]["sample"][1]<applied["headers_ns"]),"early-applied")
    return dict(pending_cycles=count,applied_cycles=len(stages)-count,post_restart_failures=0,
        channel_puts_after_restart=len(updates),extra_lists=len(hints),
        empty_hint_observed=any(x["result"]=="empty" for x in hints),
        post_restart_api_requests=len(records),post_restart_api_reads=sum(x["method"] in ("GET","LIST") for x in records),
        scale_patch_ns=span(patch["start_ns"],patch["headers_ns"]),
        first_terminating_observation_ns=span(deleting[0]["a"][1],deleting[0]["b"][1]),
        api_empty_ns=span(lo,hi),cri_exit_ns=cessation("cri"),linux_exit_ns=cessation("linux"),
        first_ata_applied_observation_ns=span(ata["a"][1],ata["status_end"][1]),
        channel_pending_write_ns=span(updates[0]["start_ns"],updates[0]["headers_ns"]),
        channel_applied_write_ns=span(applied["start_ns"],applied["headers_ns"]),
        applied_minus_api_empty_ns=[applied["start_ns"]-hi,applied["headers_ns"]-lo])


def verify(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root=r.context.AKS):
    args=(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    out=challenge(False).verify(*args)
    out.update(drain_test="FAIL" if out["restart_test"]=="FAIL" else "INCONCLUSIVE",
               drain_reason=out["restart_reason"])
    if out["restart_test"]=="FAIL" or out["status"]=="invalid":
        return out
    evaluated=challenge(True).verify(*args)
    if evaluated["restart_test"]!="PASS":
        out["drain_reason"]=evaluated["restart_reason"]
        return out
    _,_,d,_=unpack(*args)
    try:
        extra=drain_proof(d)
    except Exception as exc:
        out["drain_reason"]=str(exc) if isinstance(exc,ValueError) and re.fullmatch(r"[a-z-]+",str(exc)) else "unverified"
        return out
    out.update({k:v for k,v in evaluated.items() if k not in out})
    out.update(extra,drain_test="PASS",drain_reason="verified-drain")
    return out


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--aks-root",type=Path,default=r.context.AKS)
    for name in ("image-sha","operator-sha","cluster-uid","namespace-uid"):
        p.add_argument("--"+name,required=True)
    opt,tail=p.parse_known_args()
    result=render(opt.aks_root,opt.image_sha,opt.operator_sha,opt.cluster_uid,opt.namespace_uid,tail,sys.stdin.buffer.read())
    print(json.dumps(result,separators=(",",":")))
