"""Supplementary intervals for a validated HTTP withdrawal. Never bypass replay."""
import json

EPS=5_000_000

def need(ok):
    if not ok:raise ValueError("ambiguous time or generation")

def intervals(files,events,beams,logs,summary):
    # Caller must first verify both private copies, the signatures, all
    # identities and the two clock series with the matching edition reader.
    ev,restore=events
    need(ev["state"]=="REVOKED" and restore["state"]=="TRUSTED" and not summary["counted"])
    t=ev["utc_ns"]
    signal=json.loads(files["start.json"])+5_000_000_000
    sent=json.loads(files["revoked.json"])
    need(signal<=sent<=signal+50_000_000 and sent-EPS<=t+EPS)
    raw=[json.loads(line) for line in files["control.log"].splitlines() if line.startswith(b"{")]
    c,=[x for x in raw if x.get("event")=="trg32_journal_commit" and x["generation"]==ev["generation"]]
    record=json.loads(c["data"]["record"])
    need(record["State"]=="REVOKED" and record["Generation"]==ev["generation"])
    delta=lambda x,y:[x[0]-y[1],x[1]-y[0]]
    utc=lambda x:[x-EPS,x+EPS]
    out={"send_lag_ns":sent-signal,"decision_from_signal_ns":delta(utc(t),utc(signal)),
         "decision_from_send_ns":delta(utc(t),utc(sent)),
         "journal_from_decision_ns":[c["pre"][0]-ev["mono_after_ns"],c["post"][2]-ev["mono_before_ns"]],
         "detection_from_signal_ns":None,"decision_from_detection_ns":None,
         "propagation_ns":None,"activation_local_ns":None,"activation_from_decision_ns":None,
         "under_one_second":None,"last_success_from_decision_ns":None}
    detections=[x for x in raw if x.get("event")=="trg32_verified" and x["digest"]==record["Digest"]]
    if detections:
        d,=detections
        lo,wall,hi=d["sample"]
        need(0<lo<=hi<=ev["mono_before_ns"] and 0<wall<=t and
             max(wall-lo,t-ev["mono_before_ns"])-min(wall-hi,t-ev["mono_after_ns"])<=EPS)
        out["detection_from_signal_ns"]=delta(utc(wall),utc(signal))
        out["decision_from_detection_ns"]=[ev["mono_before_ns"]-hi,ev["mono_after_ns"]-lo]
    applied=[x for x in logs["target"] if x.get("event")=="apply" and x["generation"]==ev["generation"]]
    if applied:
        x,=applied
        r,a,b=x["received_ns"],x["active_lo_ns"],x["active_hi_ns"]
        need(x["state"]=="REVOKED" and 0<r<=a<=b<=x["lo_ns"]<=x["hi_ns"])
        diff=lambda low,high:[x["utc_ns"]-x["hi_ns"]+low-t-2*EPS,
                               x["utc_ns"]-x["lo_ns"]+high-t+2*EPS]
        out["propagation_ns"]=diff(r,r)
        out["activation_local_ns"]=[a-r,b-r]
        act=diff(a,b)
        need(act==[summary["activation_lo_from_decision_ns"],summary["activation_hi_from_decision_ns"]])
        out["activation_from_decision_ns"]=act
        out["under_one_second"]=True if act[1]<10**9 else False if act[0]>=10**9 else None
    target=sorted((x for x in beams if x["flow"]=="target"),key=lambda x:x["seq"])
    need([x["seq"] for x in target]==list(range(320)))
    post=[x for x in target[20:260] if x["start"][0]>t+EPS]
    ok=[x for x in post if x["status"]=="OK"]
    need(len(post)==summary["post_decision_n"] and len(ok)==summary["post_decision_ok"])
    out.update(remote_after_decision_n=len(post),remote_after_decision_ok=len(ok))
    if ok:
        out["last_success_from_decision_ns"]=delta(ok[-1]["end"],utc(t))
    return out


def replay(dual,aks,K):
    files,digest=K.load(dual)
    doc=K.decode(files["render.json"])
    combined=doc["contrast"]["treatment"]==K.C.TREATMENT
    entry=(K.read_combined if combined else K.V.replay_arm)(dual,aks)
    summary=entry["row"]
    need(K.EPS==EPS and summary["raw_sha256"]==digest)
    cfg=K.config(files,doc) if combined else K.L.clock_config(files)[1]
    clocks,_=K.L.clock_logs(files,doc["run"])
    beams,_,logs,_=K.L.derive_http(files,doc,clocks)
    raw,proofs=K.L.controllers(files,cfg)
    root=dict(cluster_uid=cfg["ClusterUID"],namespace_uid=cfg["NamespaceUID"],image=cfg["Image"],
              source_key=cfg["SourceKeyB64"],decision_key=cfg["PublicKeyB64"],backend=cfg["Backend"])
    _,events=K.R.decisions(raw,proofs,dict(config=cfg),root,doc["position"],K.decode(files["start.json"]))
    row=intervals(files,events,beams,logs,summary)
    row.update(raw_sha256=digest,arm=summary["arm"],verdict=summary["verdict"],counted=False)
    return entry,row

if __name__=="__main__":
    from pathlib import Path
    import argparse,sys
    p=argparse.ArgumentParser()
    p.add_argument("--lab",type=Path,required=True,help="trusted local reader edition")
    p.add_argument("--aks",type=Path,required=True)
    p.add_argument("dual",type=Path,nargs="+")
    p.add_argument("--check",type=Path)
    opt=p.parse_args()
    sys.path.insert(0,str(opt.lab.resolve()/"pilot/contribution/combined"))
    import review_combined as K
    need(len(opt.dual) in (1,2))
    entries,rows=zip(*(replay(d,opt.aks,K) for d in opt.dual))
    if len(entries)==2:K.V.contrast(*entries)
    data=(json.dumps(rows,sort_keys=True,indent=2)+"\n").encode()
    if opt.check:
        need(opt.check.read_bytes()==data)
        print("verified",len(rows),"arms")
    else:sys.stdout.buffer.write(data)
