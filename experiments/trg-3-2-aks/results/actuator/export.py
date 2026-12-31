"""Replay private HTTP04 captures and emit only a four-row aggregate CSV."""
import argparse
import csv
import io
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/"pilot"/"contribution"/"combined"))
import review_combined as K
from review_combined import V, C, R, L, EPS, S, check, decode

def signed_interval(row,key,interval):
    for i,edge in enumerate(("lo","hi")):
        row[key+"_"+edge+"_ns"]=None if interval is None else format(interval[i],"+d")

def since(sample,t):
    if sample is not None:
        return (sample["end"][0]-t-EPS,sample["end"][1]-t+EPS)

def activation(events,logs):
    def bracket(x,k):
        return (x["utc_ns"]-x["hi_ns"]+x[k]-EPS,x["utc_ns"]-x["lo_ns"]+x[k]+EPS)
    results={}
    for ev,label in zip(events,("revoke","restore")):
        items=[x for x in logs if x["event"]=="apply" and x["generation"]==ev["generation"]]
        if not items:continue
        x,=items
        check(x["state"]==ev["state"],"state")
        for kind,bounds in (("read",bracket(x,"received_ns")),
                            ("activate",(bracket(x,"active_lo_ns")[0],bracket(x,"active_hi_ns")[1]))):
            results[label+"_"+kind]=bounds
    return results

def flow_row(p2,probes,flow,events,times,receipts,summary):
    rows=sorted((x for x in probes if x["flow"]==flow),key=lambda x:x["seq"])
    local=flow.endswith("_health")
    check(len(rows)==320 and [x["seq"] for x in rows]==list(range(320)) and
          all((x["source_ip"]==x["dest_ip"]=="127.0.0.1")==local for x in rows),"path")
    t0,t1=(e["utc_ns"] for e in events)
    out=dict(flow=flow,loopback=local)
    for phase,batch in (("before",rows[:20]),("during",rows[20:260]),("after",rows[260:]),("total",rows)):
        ok=sum(x["status"]=="OK" for x in batch)
        if phase!="total":
            check(summary[flow+"_"+phase+"_n"]==len(batch) and summary[flow+"_"+phase+"_ok"]==ok,"totals")
        out[phase+"_n"]=len(batch)
        out[phase+"_ok"]=ok
        out[phase+"_connect_timeout"]=sum(x["step"]=="connect" and x["status"]=="TIMEOUT" for x in batch)
        out[phase+"_refused"]=sum(x["status"]=="REFUSED" for x in batch)
        out[phase+"_other"]=len(batch)-ok-out[phase+"_connect_timeout"]-out[phase+"_refused"]
    def report(key,batch):
        out[key+"_n"]=None if batch is None else len(batch)
        out[key+"_ok"]=None if batch is None else sum(x["status"]=="OK" for x in batch)
        out[key+"_rx"]=None if batch is None else sum(x["event_id"] in receipts for x in batch)
    # Keep the original 60 s denominator separate from signed-decision intervals.
    main=[x for x in rows[20:260] if x["start"][0]>t0+EPS]
    decision=[x for x in rows if x["start"][0]>t0+EPS and x["end"][1]<t1-EPS]
    after=[x for x in rows[260:] if x["start"][0]>t1+EPS]
    a,b=times.get("revoke_activate"),times.get("restore_activate")
    blocked=None if not a or not b else [x for x in rows if x["start"][0]>a[1] and x["end"][1]<b[0]]
    report("main_after_decision",main)
    report("between_decisions",decision)
    report("between_activations",blocked)
    report("after_restore_decision",after)
    stable=p2.five(main,p2.LOSSES)
    recovery=p2.five(after,{"OK"})
    before=[x for x in rows if x["end"][1]<t0-EPS and x["status"]=="OK"]
    ok=[x for x in main if x["status"]=="OK"]
    recovered=[x for x in after if x["status"]=="OK"]
    for label,record,t in (
        ("prior_ok_from_t0",before[-1] if before else None,t0),
        ("last_main_ok_from_t0",ok[-1] if ok else None,t0),
        ("first_of_five_losses_from_t0",stable[0] if stable else None,t0),
        ("fifth_loss_from_t0",stable[-1] if stable else None,t0),
        ("first_ok_from_restore",recovered[0] if recovered else None,t1),
        ("fifth_ok_from_restore",recovery[-1] if recovery else None,t1)):
        signed_interval(out,label,since(record,t))
    if flow=="target":
        check(len(main)==summary["post_decision_n"] and len(ok)==summary["post_decision_ok"],"post_decision")
        for k,r in (("stable_start",stable[0] if stable else None),("confirmed",stable[-1] if stable else None),
                    ("last_ok",ok[-1] if ok else None),("recovery",recovery[-1] if recovery else None)):
            check((since(r,t1 if k=="recovery" else t0) or (None,None))==
                  (summary[k+"_lo_ns"],summary[k+"_hi_ns"]),"timing")
    return out

def export(dual,aks):
    files,digest=K.load(dual)
    doc=decode(files["render.json"])
    arm=doc["contrast"]["treatment"]
    combined=arm==C.TREATMENT
    replay=K.read_combined if combined else V.replay_arm
    summary=replay(dual,aks)["row"]
    check(summary["raw_sha256"]==digest and summary["counted"] is False,"archive")
    cfg=K.config(files,doc) if combined else L.clock_config(files)[1]
    clocks,_=L.clock_logs(files,doc["run"])
    beams,_,logs,_=L.derive_http(files,doc,clocks)
    raw,proofs=L.controllers(files,cfg)
    root=dict(cluster_uid=cfg["ClusterUID"],namespace_uid=cfg["NamespaceUID"],image=cfg["Image"],
              source_key=cfg["SourceKeyB64"],decision_key=cfg["PublicKeyB64"],backend=cfg["Backend"])
    _,events=R.decisions(raw,proofs,dict(config=cfg),root,doc["position"],decode(files["start.json"]))
    times=activation(events,logs["target"])
    meta=dict(arm=arm,placement=summary["placement"],observer=summary["observer"],
              verdict=summary["verdict"],packet_attribution=summary["attribution"],
              t0_minus_scheduled_signal_ns=format(summary["decision_after_signal_ns"],"+d"))
    for ev,label in zip(events,("revoke","restore")):
        for name in ("read","activate"):
            key=label+"_"+name
            bounds=times.get(key)
            rel=None if bounds is None else (bounds[0]-ev["utc_ns"]-EPS,bounds[1]-ev["utc_ns"]+EPS)
            signed_interval(meta,key+"_from_decision",rel)
            if key=="revoke_activate":
                check((rel or (None,None))==(summary["activation_lo_from_decision_ns"],
                      summary["activation_hi_from_decision_ns"]),"kernel_timing")
    samples=[x for x in logs["target"] if x["event"]=="sample"]
    for i,kind in enumerate(("ingress","egress")):
        meta["drops_"+kind+"_80s"]=None if not samples else samples[-1]["counts"][i]["Drops"]-samples[0]["counts"][i]["Drops"]
    meta.update(drops_between_deny_samples=summary["drop_delta"],raw_sha256=digest,runner_sha256=summary["script_sha256"],
                http_sha256=L.IMAGE.split(":")[1],controller_sha256=doc["controlImage"].split(":")[-1])
    rec={x["request_id"] for member in ("target","witness") for x in logs[member] if x["event"]=="rx"}
    p2=R.reader(aks)
    rows=[dict(**flow_row(p2,beams,flow,events,times,rec,summary),**meta)
          for flow in ("target","target_health","witness","witness_health")]
    buf=io.StringIO()
    writer=csv.DictWriter(buf,fieldnames=list(rows[0]),lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return arm,buf.getvalue().encode()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--aks",type=Path,required=True)
    p.add_argument("dual",type=Path)
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--write",action="store_true")
    mode.add_argument("--check",action="store_true")
    args=p.parse_args()
    try:
        arm,csv_bytes=export(args.dual,args.aks)
        check(arm in ("ebpf","no-filter",C.TREATMENT),"arm")
        dst=HERE/(arm+".csv")
        if args.write:
            with dst.open("xb") as f:f.write(csv_bytes)
        elif args.check:check(dst.read_bytes()==csv_bytes,"different_csv")
        else:sys.stdout.buffer.write(csv_bytes)
    except Exception as e:
        print("Export refusé — "+type(e).__name__,file=sys.stderr)
        return 3
    return 0

if __name__=="__main__":sys.exit(main())
