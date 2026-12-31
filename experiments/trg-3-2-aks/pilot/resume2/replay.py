"""Verify fresh-2 after the complete scoped and fresh-1 validations."""
import argparse
import json
from pathlib import Path
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import diagnose as d
need=d.need
TIMEOUT=130_000_000
PERIOD=200_000_000
SLOTS=80
KEEP={"in_keep":("client","target"),"out_keep":("target","witness"),"control_keep":("client","witness")}

def nat(x):return type(x) is int and x>=0

def evidence(logs,flow,run,denied,restored):
    sender,receiver=KEEP[flow]
    tx=[x for x in logs[sender] if x["event"]=="probe" and x["flow"]==flow]
    rx=[x for x in logs[receiver] if x["event"]=="rx" and x["flow"]==flow]
    replies=[x for x in logs[sender] if x["event"] in ("keep_ack","late") and x["flow"]==flow]
    for seq in (tx,rx,replies):
        need(len(seq)<=SLOTS and all(nat(x["seq"]) and x["seq"]==i for i,x in enumerate(seq)),"stream sequence")
    need(len(tx)==SLOTS and len(replies)<=len(rx),"stream coverage")
    need(all(x["rx_ns"]<=y["rx_ns"] for x,y in zip(rx,rx[1:])),"read order")
    need(all(x["reply_ns"]<=y["reply_ns"] for x,y in zip(replies,replies[1:])),"reply order")
    samples=[]
    complete=[]
    ontime=[]
    for i,x in enumerate(tx):
        lo,hi=x["write_lo_ns"],x["write_hi_ns"]
        now,end=x["scheduled_ns"],x["deadline_ns"]
        need(now==tx[0]["scheduled_ns"]+i*PERIOD and end==now+TIMEOUT and
             now<=x["start_ns"]<=x["sent_ns"]<=lo<=hi<=x["end_ns"]<=x["lo_ns"],"write timing")
        raw=f"{run} {flow} {i} {x['sent_ns']} {x['server']} {end} {x['source_epoch']}\n".encode()
        need(nat(x["write_size"]) and nat(x["write_count"]) and
             x["write_count"]<=x["write_size"]==len(raw) and type(x["write_ok"]) is bool,"write length")
        if x["write_ok"]:
            need(x["write_count"]==len(raw) and x.get("stage")!="write","write lost")
            complete.append(x)
        else:
            need(x.get("stage")=="write" and x["status"] not in ("ok","stale"),"write error")
        if i<len(rx):
            r=rx[i]
            need(x["write_ok"] and lo<=r["rx_ns"]<=r["decision_ns"],"receipt before write")
        if i<len(replies):
            y=replies[i]
            r=rx[i]
            need(y["sent_ns"]==x["sent_ns"] and y["result"]==r["result"] and
                 r["decision_ns"]<=y["reply_ns"]<=y["lo_ns"],"reply provenance")
            need(y["event"]==("keep_ack" if y["reply_ns"]<end else "late"),"deadline tag")
            if y["event"]=="keep_ack":ontime.append(i)
        if x["status"] in ("ok","stale"):
            need(i in ontime and x["reply_ns"]==replies[i]["reply_ns"] and
                 x["reply_ns"]<=x["consumed_ns"]<end and x["consumed_ns"]<=x["end_ns"] and
                 (x["status"]=="ok")== (replies[i]["result"]=="accepted"),"late credited")
        else:
            need("reply_ns" not in x,"unmatched success")
        s=x["tcp_after"]
        need(s["OK"] is True and x["end_ns"]<=s["Begin"]<=s["End"]<=x["lo_ns"] and
             all(nat(s[k]) for k in ("Cookie","State","Backoff","Retries","RTOus","Unacked",
                                        "Retrans","TotalRetrans","NotSent","BytesAcked")) and
             0<s["Cookie"]<2**64 and 0<s["State"]<=255 and max(s["Backoff"],s["Retries"])<=255 and
             0<s["RTOus"]<2**32 and max(s["Unacked"],s["Retrans"],s["TotalRetrans"],s["NotSent"])<2**32
             and s["BytesAcked"]<2**64,"socket observation")
        samples.append(s)
    need(len({s["Cookie"] for s in samples})==1 and
         all(a["End"]<=b["Begin"] and a["TotalRetrans"]<=b["TotalRetrans"]
             and a["BytesAcked"]<=b["BytesAcked"] for a,b in zip(samples,samples[1:])),"socket drift")
    during=[x for x in tx if denied["active_hi_ns"]<x["sent_ns"]<restored["active_lo_ns"]]
    bounded=[x for x in complete if denied["active_hi_ns"]<x["write_lo_ns"]<=x["write_hi_ns"]<restored["active_lo_ns"]]
    post=[x for x in tx if x["start_ns"]>restored["active_hi_ns"]]
    need(post and during,"coverage")
    j=post[0]["seq"]
    last_before=[s for s in samples if s["End"]<restored["active_lo_ns"]]
    need(last_before,"pre restore coverage")
    def counter(s):
        return {k:s[k] for k in ("RTOus","Backoff","Retries","Unacked","Retrans","TotalRetrans","NotSent","BytesAcked")}
    result=dict(slots=SLOTS,constant_socket_cookie=True,write_attempts=len(tx),
                complete_writes=len(complete),write_failures=SLOTS-len(complete),
                write_not_complete_before_deadline=sum(x["write_hi_ns"]>=x["deadline_ns"] for x in complete),
                invoked_in_denial=len(during),complete_wholly_in_denial=len(bounded),
                received_wholly_written_in_denial=sum(x["seq"]<len(rx) for x in bounded),
                accepted_wholly_written_in_denial=sum(x["seq"]<len(rx) and rx[x["seq"]]["result"]=="accepted" for x in bounded),
                replies_read=len(replies),missing_replies=SLOTS-len(replies),
                on_time_replies=len(ontime),late_replies=len(replies)-len(ontime),
                uncredited_on_time=sum(tx[i]["status"] not in ("ok","stale") for i in ontime),
                started_after_release=len(post),on_time_ok_after_release=sum(x["status"]=="ok" for x in post),
                before_release=counter(last_before[-1]),first_post_end=counter(samples[j]),
                retrans_delta=samples[-1]["TotalRetrans"]-samples[0]["TotalRetrans"],
                rto_max_us=max(s["RTOus"] for s in samples),backoff_max=max(s["Backoff"] for s in samples),
                notsent_max_bytes=max(s["NotSent"] for s in samples),max_observation_ns=max(s["End"]-s["Begin"] for s in samples))
    return samples[0]["Cookie"],result

def check(files,trusted,digest):
    v=d.parent("replay.py")
    need(digest not in (d.DIGEST,"sha256:"+"0"*64),"fresh-2 digest")
    report=v.check(files,trusted,digest)
    name=report["run"]
    need(re.fullmatch("trg32-fresh-[au]-02",name),"run")
    report.update(version="fresh-2",cooperative_only=True,socket_observations="INCONCLUSIVE",
                  identifies_packet_rule=False,continuous_read=True)
    parse=v.module(True).parse
    logs={role:[parse(row) for row in files[role+".log"].splitlines()]
          for role in ("client","target","witness")}
    _,deny,restore=(row for row in logs["target"] if row["event"]=="apply")
    summaries={}
    cookies=set()
    # Do not discard an independently proven application failure if kernel
    # counters are missing. No socket conclusion then, even if traffic resumed.
    try:
        for actor,records in logs.items():
            for e in records:
                if e["event"] in ("keep_ack","late"):
                    need(e["flow"] in KEEP and KEEP[e["flow"]][0]==actor,"foreign ack")
        for flow in KEEP:
            key,s=evidence(logs,flow,name,deny,restore)
            need(key not in cookies,"shared socket")
            cookies.add(key)
            app=report["application"][flow]
            need(s["on_time_ok_after_release"]==app["started_after_release"]["in_time_success"] and
                 s["invoked_in_denial"]==app["written_during_denial"]["sent"],"denominator")
            summaries[flow]=s
        report.update(first_after_release=d.projection(files,parse),socket=summaries,socket_observations="verified")
    except (ValueError,TypeError,KeyError,IndexError) as exc:
        report["socket_error"]=str(exc) if isinstance(exc,ValueError) and re.fullmatch("[a-z ]{1,40}",str(exc)) else type(exc).__name__
    return report

def main():
    p=argparse.ArgumentParser()
    p.add_argument("folder",type=Path)
    p.add_argument("--manifest-sha",required=True)
    p.add_argument("--digest",required=True)
    args=p.parse_args()
    out=check(d.read(args.folder),args.manifest_sha,args.digest)
    print(json.dumps(out,sort_keys=True,allow_nan=False))
    if out["socket_observations"]!="verified":raise SystemExit(3)

if __name__=="__main__":
    try:main()
    except Exception as exc:
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch("[a-zA-Z _]{1,60}",str(exc)) else type(exc).__name__
        print(json.dumps(dict(status="INCONCLUSIVE",reason=reason)));raise SystemExit(3)
