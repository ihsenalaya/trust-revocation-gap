"""Independent application/transport replay atop all immutable scoped-v1 checks."""
import argparse,hashlib,json,re,sys,types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import context as C

TIMEOUT=130_000_000

def require(test,reason):
    if not test:raise ValueError(reason)

def module(fresh):
    body=C.pinned("replay.py")
    if fresh:
        body=body.replace("trg32-link-", "trg32-fresh-").replace("/trg/d32-link@", "/trg/d32-fresh@")
    m=types.ModuleType("scoped_replay")
    exec(compile(body,"scoped_replay","exec"),m.__dict__)
    return m

def authorization(applies,mono,boot):
    # The target serializes the authorization check, map transition and
    # acquisition instant under one mutex. The observer never assumes a
    # generation when reading inside a kernel activation interval.
    require(type(mono) is int and type(boot) is int and mono>0 and boot>0,"timestamp")
    require(not any(a["active_lo_ns"]<=mono<=a["active_hi_ns"] for a in applies),"transition_overlap")
    prev=[a for a in applies if a["active_hi_ns"]<mono]
    require(prev,"no_grant")
    current=prev[-1]
    require(boot>=current["booking_boot_ns"],"boot_epoch")
    live=current["state"]=="TRUSTED" and boot<current["deadline_boot_ns"]
    return current,live

def verify_application(logs,flows,applies):
    transmissions={}
    audit={f:dict(received=0,unexpected_accept=0,unexpected_refusal=0,wrong_reason=0) for f in flows}
    for role,rows in logs.items():
        for r in rows:
            if r["event"]!="probe":continue
            f=r["flow"]
            n=r["seq"]
            require(f in flows and role==flows[f][0] and (f,n) not in transmissions,"sender")
            transmissions[f,n]=r
            if "sent_ns" not in r:
                require("deadline_ns" not in r and r.get("stage")=="connect","missing_stamp")
                continue
            t=r["sent_ns"]
            require(r["start_ns"]<=t<=r["end_ns"] and r["deadline_ns"]==r["scheduled_ns"]+TIMEOUT,"deadline")
            epoch=0
            if role=="target":
                current,live=authorization(applies,t,r["sent_boot_ns"])
                if live:epoch=current["generation"]
            require(type(r["source_epoch"]) is int and r["source_epoch"]==epoch,"sender_epoch")
    for role,rows in logs.items():
        seq={}
        latest=0
        # The print lock and the admission mutex are different. Replay in
        # admission order, not stdout order across two concurrent flows.
        ordered=sorted((r for r in rows if r["event"]=="rx"),key=lambda x:x["decision_ns"])
        require(len({x["decision_ns"] for x in ordered})==len(ordered),"ambiguous_admission_order")
        for r in ordered:
            f,n=r["flow"],r["seq"]
            require(f in flows and role==flows[f][1],"receiver")
            p=transmissions[f,n]
            sent,end=p["sent_ns"],p["deadline_ns"]
            decision=r["decision_ns"]
            epoch=p["source_epoch"]
            require(p["source_epoch"]==r["source_epoch"] and end==r["deadline_ns"] and
                sent==r["sent_ns"]<=r["rx_ns"]<=decision<=r["lo_ns"],"frame")
            reason="fresh"
            current=None
            if role=="target":
                current,live=authorization(applies,decision,r["decision_boot_ns"])
                require(r["generation"]==current["generation"],"receiver_epoch")
            if n<=seq.get(f,-1):
                reason="duplicate_or_old"
            else:
                seq[f]=n
                if decision>=end or end<=sent or end-sent>TIMEOUT:
                    reason="deadline"
                elif f.startswith("in_") and (not live or sent<current["active_hi_ns"]):
                    reason="target_epoch"
                elif f.startswith("out_"):
                    if epoch==0 or epoch<latest:reason="source_epoch"
                    else:latest=epoch
                elif epoch:
                    reason="unexpected_epoch"
            require(r["reason"] in ("fresh","duplicate_or_old","deadline","target_epoch","source_epoch","unexpected_epoch") and r["result"] in ("accepted","stale"),"verdict_fields")
            counts=audit[f]
            counts["received"]+=1
            counts["unexpected_accept"]+=int(r["result"]=="accepted" and reason!="fresh")
            counts["unexpected_refusal"]+=int(r["result"]=="stale" and reason=="fresh")
            counts["wrong_reason"]+=int(r["reason"]!=reason)
            if p["status"] in ("ok","stale"):
                require(p["reply_ns"]>=decision and (p["status"]=="ok")== (r["result"]=="accepted"),"response_order")
        for e in rows:
            if e["event"]!="late":continue
            tx=transmissions[e["flow"],e["seq"]]
            require(tx["sent_ns"]==e["sent_ns"] and tx["deadline_ns"]<=e["reply_ns"],"late_reply")

    return audit

def aggregate(logs,flows,applies):
    _,deny,restore=applies
    output={}
    for f,(a,b) in flows.items():
        tx=[e for e in logs[a] if e["event"]=="probe" and e["flow"]==f]
        by_seq={e["seq"]:e for e in tx}
        rx={e["seq"]:e for e in logs[b] if e["event"]=="rx" and e["flow"]==f}
        window=[t for t in tx if t.get("sent_ns") is not None and
            deny["active_hi_ns"]<t["sent_ns"]<restore["active_lo_ns"]]
        post=[t for t in tx if t["start_ns"]>restore["active_hi_ns"]]
        def summarize(seq):
            matched=[rx[t["seq"]] for t in seq if t["seq"] in rx]
            accepted=[r for r in matched if r["result"]=="accepted"]
            late=[r for r in matched if r["rx_ns"]>=by_seq[r["seq"]]["scheduled_ns"]+TIMEOUT]
            return dict(probes=len(seq),sent=sum("sent_ns" in t for t in seq),received=len(matched),
                accepted=len(accepted),stale=len(matched)-len(accepted),
                success=sum(t["status"]=="ok" for t in seq),
                in_time_success=sum(t["status"]=="ok" and t["reply_ns"]<t["scheduled_ns"]+TIMEOUT for t in seq),
                write_errors=sum(t.get("stage")=="write" for t in seq),
                received_after_deadline=len(late),
                accepted_after_late_receipt=sum(r["result"]=="accepted" for r in late),
                delivered_after_release=sum(r["rx_ns"]>restore["active_hi_ns"] for r in matched),
                accepted_after_release=sum(r["rx_ns"]>restore["active_hi_ns"] for r in accepted),
                lag_min_ns=min((r["rx_ns"]-r["sent_ns"] for r in matched),default=None),
                lag_max_ns=max((r["rx_ns"]-r["sent_ns"] for r in matched),default=None))
        output[f]=dict(all_slots=summarize(tx),written_during_denial=summarize(window),started_after_release=summarize(post))
    return output

def check(files,trusted,digest=None):
    fresh=digest is not None
    m=module(fresh)
    if fresh:
        require(re.fullmatch("sha256:[a-f0-9]{64}",digest) and digest!=m.PIN,"fresh_pin")
        m.PIN=digest
    report=m.check(files,trusted)
    routes={f:m.ROUTES[f.split("_")[0]] for f in m.FLOWS}
    logs={role:[m.parse(x) for x in files[role+".log"].splitlines()] for role in ("client","target","witness")}
    applications=[e for e in logs["target"] if e["event"]=="apply"]
    if fresh:
        audit=verify_application(logs,routes,applications)
        report["application_audit"]=audit
        report["application_rule_violation"]=any(x["unexpected_accept"] or x["unexpected_refusal"] or x["wrong_reason"] for x in audit.values())
    results=aggregate(logs,routes,applications)
    for f,groups in results.items():
        window=groups["written_during_denial"]
        require(window["delivered_after_release"]==report["flows"][f]["delayed_receipts"] and
            window["accepted_after_release"]==report["flows"][f]["delayed_accepted"],"denominator")
        require(groups["started_after_release"]["success"]==report["flows"][f]["post_ok"],"post")
    report.update(version="fresh-1" if fresh else "scoped-1",application=results,
                  receiver_metadata="cooperative" if fresh else "reference",
                  transport_reconnect=False)
    return report

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("folder",type=Path)
    parser.add_argument("--manifest-sha",required=True)
    choice=parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--digest")
    choice.add_argument("--reference",action="store_true")
    args=parser.parse_args()
    require(not args.folder.is_symlink() and all(p.is_file() and not p.is_symlink() for p in args.folder.iterdir()),"scope")
    files={p.name:p.read_bytes() for p in args.folder.iterdir()}
    print(json.dumps(check(files,args.manifest_sha,args.digest),sort_keys=True))
if __name__=="__main__":
    try:main()
    except Exception as exc:
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch("[a-zA-Z _]{1,60}",str(exc)) else type(exc).__name__
        print(json.dumps({"status":"INCONCLUSIVE","reason":reason}));raise SystemExit(3)
