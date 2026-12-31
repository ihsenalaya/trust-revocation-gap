"""Verify the sealed Fresh-3 stream independently, including local non-sends."""
import argparse,base64,hashlib,json,re,sys,types
from collections import Counter
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
sys.path.insert(0,str(Path(__file__).resolve().parent))
import context as C

need=C.d.need
one=C.one
TIMEOUT=130_000_000
PERIOD=200_000_000
N=80
def prior():
    # Keep original controls, except recognizing the separately proved local
    # non-send status. Its inclusion does not qualify as a network refusal.
    p=C.d.parent("context.py")
    src=one(p.pinned("replay.py"),'v["status"] in ("timeout","closed","denied","ok","stale")',
        '''(v["status"] in ("timeout","closed","denied","ok","stale") or
                 (flow in ("in_keep","out_keep") and v["status"]=="local_refusal" and v["stage"]=="application"))''')
    old=p.pinned
    p.pinned=lambda k:src if k=="replay.py" else old(k)
    a=C.d.pinned("replay.py").replace("import context as C","")
    a=one(a,'r.get("stage")=="connect"','(r.get("stage")=="connect" or (f in ("in_keep","out_keep") and r["status"]=="local_refusal" and r["stage"]=="application"))')
    mod=types.ModuleType("frozen_app");mod.C=p;mod.__file__=str(C.OLD.parent/"reconnect/replay.py")
    exec(compile(a,mod.__file__,"exec"),mod.__dict__)
    return mod
A=prior()
M=A.module(True)
nat=C.module("replay.py").nat

def decoded(s,n):
    b=base64.b64decode(s,validate=True)
    need(len(b)==n and base64.b64encode(b).decode()==s,"base64")
    return b
def public(logs,dest):
    rec,=[e for e in logs[dest] if e["event"]=="receiver_key"]
    need(rec["index"]==2,"bootstrap")
    return Ed25519PublicKey.from_public_bytes(decoded(rec["public"],32))

def verify_reply(pub,q,r,applies):
    if "permit" not in q:
        need("proof" not in q and "checked_ns" not in q and "permit_hash" not in q,"partial permit")
        if q["status"]=="ok":
            need(q["flow"]=="in_new" and q["permit_unavailable"] is True,"missing permission")
        return None
    need(q["status"]=="ok" and q.get("permit_unavailable") is None and r["result"]=="accepted","permit without ack")
    need(q["sent_ns"]<=r["decision_ns"]<=q["reply_ns"]<=q["checked_ns"]<=q["end_ns"],"permit order")
    epoch=q["source_epoch"];record="";expires=None
    if q["flow"]=="in_new":
        a,live=A.authorization(applies,r["decision_ns"],r["decision_boot_ns"])
        need(live and a["generation"]==r["generation"],"receiver denied")
        epoch=a["generation"];record=M.digest(a["envelope"]["Anchor"])
        expires=M.stamp(M.parse(a["envelope"]["Anchor"])["Expires"])-5_000_000
    need(nat(epoch) and epoch>0,"permit epoch")
    p=dict(Run=q["run"],Flow=q["flow"],Server=q["server"],Seq=q["seq"],Sent=q["sent_ns"],
            Deadline=q["deadline_ns"],Check=r["decision_ns"],Epoch=epoch,Record=record)
    need(M.canonical(p)==M.canonical(q["permit"]),"wrong challenge")
    raw=("TRG32/app-ready/v3\n"+M.canonical(p)).encode()
    pub.verify(decoded(q["proof"],64),raw)
    need(q["permit_hash"]==M.digest(raw),"link")
    return epoch,expires

def check_slot(k,q,challenge,applies):
    # The new connection and its paired operation share a single absolute deadline.
    end=k["scheduled_ns"]+TIMEOUT
    at=k["gate_ns"];boot=k["gate_boot_ns"]
    need(k["scheduled_ns"]==q["scheduled_ns"] and k["seq"]==q["seq"] and k["flow"]==q["flow"][:-3]+"keep" and
         k["start_ns"]<=at<=k["end_ns"] and 0<boot and k["gate_utc_ns"]>0 and
         abs((k["gate_utc_ns"]-at)-(k["utc_ns"]-k["lo_ns"]))<=5_000_000,"gate order")
    outbound=k["flow"]=="out_keep"
    active=True
    if outbound:
        local,active=A.authorization(applies,at,boot)
        need(local["generation"]==k["gate_epoch"],"local head")
    else:need(k["gate_epoch"]==0,"client head")
    permit=k["gate_hash"]!=""
    if permit:
        need(challenge is not None and k["gate_hash"]==q["permit_hash"] and k["gate_generation"]==challenge[0] and
             q["checked_ns"]<=at,"permission link")
    else:
        need(k["gate_generation"]==0 and (challenge is None or at>=end),"permission omitted")
    if outbound and not active:reason="target_not_authorized"
    elif not permit:reason="no_slot_permit"
    elif q["checked_ns"]>=end or at>=end:reason="slot_elapsed"
    elif not outbound and k["gate_utc_ns"]>=challenge[1]:reason="lease_elapsed"
    elif outbound and k["gate_generation"]!=k["gate_epoch"]:reason="changed_epoch"
    else:reason=None
    if reason is None:
        need(k["attempted"] is True and k["sent_ns"]==at and k["sent_boot_ns"]==boot and
             k["status"]!="local_refusal" and "local_reason" not in k and
             k["source_epoch"]==(challenge[0] if outbound else 0),"write without permission")
    else:
        need(k["status"]=="local_refusal" and k["stage"]=="application" and
             k["local_reason"]==reason and k["attempted"] is False and k["write_count"]==0 and
             not set(k).intersection(("sent_ns","deadline_ns","reply_ns","source_epoch","write_lo_ns",
                        "write_hi_ns","sent_boot_ns","write_ok","write_size","consumed_ns")),"masked emission")
    return reason

def socket_sample(x):
    s=x["tcp_after"]
    need(s["OK"] is True and x["end_ns"]<=s["Begin"]<=s["End"]<=x["lo_ns"] and
         all(nat(s[k]) for k in ("Cookie","State","Backoff","Retries","RTOus","Unacked",
                                  "Retrans","TotalRetrans","NotSent","BytesAcked")) and
         0<s["Cookie"]<2**64 and 0<s["State"]<=255 and max(s["Backoff"],s["Retries"])<=255 and
         0<s["RTOus"]<2**32 and max(s["Unacked"],s["Retrans"],s["TotalRetrans"],s["NotSent"])<2**32
         and s["BytesAcked"]<2**64,"socket observation")
    return s
def verify_stream(logs,base,applies):
    sender,receiver=M.ROUTES[base]
    flow=base+"_keep"
    def select(role,kinds,f):
        return [r for r in logs[role] if r["event"] in kinds and r["flow"]==f]
    tx=select(sender,["probe"],flow)
    new=select(sender,["probe"],base+"_new")
    new_rx={r["seq"]:r for r in select(receiver,["rx"],base+"_new")}
    replies=select(sender,["late","keep_ack"],flow)
    rx=select(receiver,["rx"],flow)
    need([v["seq"] for v in tx]==[v["seq"] for v in new]==list(range(N)),"slots")
    indices=[];permitted=0;last=0
    pub=public(logs,receiver)
    samples=[];faults=[];ambiguous=[];written=[]
    _,deny,restored=applies
    for i,k in enumerate(tx):
        s=socket_sample(k);samples.append(s)
        if base=="control":
            need(k["status"]!="local_refusal" and "gate_ns" not in k,"control suppressed")
        else:
            c=verify_reply(pub,new[i],new_rx.get(i),applies)
            if c is not None:
                need(c[0]>=last,"epoch rollback")
                last=c[0];permitted+=1
            if check_slot(k,new[i],c,applies):
                indices.append(i)
                continue
        lo,hi=k["write_lo_ns"],k["write_hi_ns"]
        end=k["deadline_ns"]
        need(k["scheduled_ns"]<=k["start_ns"]<=k["sent_ns"]<=lo<=hi<=k["end_ns"]<=k["lo_ns"] and
             end==k["scheduled_ns"]+TIMEOUT,"write order")
        payload=f"{k['run']} {flow} {i} {k['sent_ns']} {k['server']} {end} {k['source_epoch']}\n".encode()
        need(nat(k["write_count"]) and nat(k["write_size"]) and
             k["write_count"]<=k["write_size"]==len(payload) and type(k["write_ok"]) is bool,"write size")
        if not k["write_ok"]:
            need(k.get("stage")=="write" and k["status"] not in ("ok","stale"),"write error")
            faults.append(i)
        else:
            need(k["write_count"]==len(payload) and k.get("stage")!="write","short write")
            written.append(i)
        if base!="control":
            # Never retrospectively re-label an old permission as a denial.
            for change in (deny,restored):
                if new[i]["permit"]["Check"]<=change["active_hi_ns"] and change["active_lo_ns"]<=hi:
                    ambiguous.append(i)
    for series in (rx,replies):
        need(all(nat(r["seq"]) for r in series) and len(series)<=len(written) and
             [r["seq"] for r in series]==written[:len(series)],"wire order")
    need(len(replies)<=len(rx) and all(a["rx_ns"]<=b["rx_ns"] for a,b in zip(rx,rx[1:])) and
         all(a["reply_ns"]<=b["reply_ns"] for a,b in zip(replies,replies[1:])),"arrival")
    acks={r["seq"]:r for r in replies}
    rec={r["seq"]:r for r in rx}
    for i,r in rec.items():
        k=tx[i]
        need(k["write_lo_ns"]<=r["rx_ns"]<=r["decision_ns"],"read")
        if i not in acks:continue
        y=acks[i]
        need(y["sent_ns"]==k["sent_ns"] and y["result"]==r["result"] and
             r["decision_ns"]<=y["reply_ns"]<=y["lo_ns"] and
             y["event"]==("keep_ack" if y["reply_ns"]<k["deadline_ns"] else "late"),"ack")
    for k in tx:
        i=k["seq"]
        if k["status"] in ("ok","stale"):
            need(i in acks and k["reply_ns"]==acks[i]["reply_ns"] and
                 k["reply_ns"]<=k["consumed_ns"]<k["deadline_ns"] and k["consumed_ns"]<=k["end_ns"] and
                 (k["status"]=="ok")== (acks[i]["result"]=="accepted"),"late credited")
        else:need("reply_ns" not in k,"phantom ack")
    need(len({s["Cookie"] for s in samples})==1 and all(a["End"]<=b["Begin"] and a["TotalRetrans"]<=b["TotalRetrans"] and
         a["BytesAcked"]<=b["BytesAcked"] for a,b in zip(samples,samples[1:])),"socket drift")
    need(len(indices)+len(written)+len(faults)==N,"conservation")
    window=[i for i in written if deny["active_hi_ns"]<tx[i]["write_lo_ns"]<=tx[i]["write_hi_ns"]<restored["active_lo_ns"]]
    local=[i for i in indices if deny["active_hi_ns"]<tx[i]["gate_ns"]<restored["active_lo_ns"]]
    post=[k for k in tx if k["start_ns"]>restored["active_hi_ns"]]
    first=post[0]
    def counts(seq):
        return dict(slots=len(seq),local_refused=sum(k["seq"] in indices for k in seq),
              writes=sum(k["seq"] in written for k in seq),write_failed=sum(k["seq"] in faults for k in seq),
              successful=sum(k["status"]=="ok" for k in seq))
    sock=samples[first["seq"]]
    out=dict(all_slots=counts(tx),post=counts(post),constant_cookie=True,
        observed_established_all=all(s["State"]==1 for s in samples),
        gate_reasons=dict(Counter(tx[i]["local_reason"] for i in indices)),local_inside_denial=len(local),
        new_signed_checks=permitted if base!="control" else None,ambiguous_slots=sorted(set(ambiguous)),
        complete_wholly_in_denial=len(window),denied_written_then_accepted=sum(i in rec and rec[i]["result"]=="accepted" for i in window),
        late_replies=sum(r["event"]=="late" for r in replies),missing_replies=len(written)-len(replies),
        first_after_release=dict(seq=first["seq"],status=first["status"],rto_us=sock["RTOus"],unacked=sock["Unacked"],
            pending_bytes=sock["NotSent"],reply_elapsed_ns=first["reply_ns"]-first["scheduled_ns"] if "reply_ns" in first else None),
        retrans_delta=samples[-1]["TotalRetrans"]-samples[0]["TotalRetrans"],max_pending_bytes=max(s["NotSent"] for s in samples))
    return samples[0]["Cookie"],out

def check(files,trusted,digest):
    need(digest not in (C.d.DIGEST,"sha256:"+"0"*64),"image")
    report=A.check(files,trusted,digest)
    need(re.fullmatch("trg32-fresh-[au]-03",report["run"]),"run")
    logs={role:[M.parse(row) for row in files[role+".log"].splitlines()] for role in ("client","target","witness")}
    apps=[e for e in logs["target"] if e["event"]=="apply"]
    need(logs["target"][1]["public"]!=logs["witness"][1]["public"],"receiver keys")
    sums={};cookies=set()
    for role,rows in logs.items():
        for r in rows:
            if r["event"] in ("late","keep_ack"):need(r["flow"] in M.FLOWS and r["flow"].endswith("_keep") and
                M.ROUTES[r["flow"].split("_")[0]][0]==role,"foreign response")
            if r["event"]=="probe" and r["status"]=="local_refusal":need(r["flow"] in ("in_keep","out_keep"),"new withheld")
    for base in M.ROUTES:
        key,row=verify_stream(logs,base,apps)
        need(key not in cookies,"shared socket");cookies.add(key)
        flow=base+"_keep"
        need(row["post"]["successful"]==report["application"][flow]["started_after_release"]["in_time_success"],"post")
        sums[flow]=row
    report.update(version="fresh-3",cooperative_only=True,identifies_packet_rule=False,continuous_read=True,
             socket=sums,socket_observations="verified",local_refusals_credit_network=False)
    return report
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("folder",type=Path)
    p.add_argument("--manifest-sha",required=True)
    p.add_argument("--digest",required=True)
    a=p.parse_args()
    try:out=check(C.d.read(a.folder),a.manifest_sha,a.digest)
    except Exception as e:
        reason=str(e) if type(e) is ValueError and re.fullmatch("[a-zA-Z _]{1,60}",str(e)) else type(e).__name__
        print(json.dumps({"status":"INCONCLUSIVE","reason":reason}));raise SystemExit(3)
    print(json.dumps(out,sort_keys=True,allow_nan=False))
