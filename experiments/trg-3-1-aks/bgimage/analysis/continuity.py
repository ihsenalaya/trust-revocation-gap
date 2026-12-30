# SPDX-License-Identifier: Apache-2.0
"""Complément de traffic/verify.py. Aucun appel réseau, aucune tentative ajoutée."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import types

HASH="e9e3d2c38dc894db5255f7f894d41d8e99489e8a48f821a5b142711c818ef2c8"
N=10**9
JITTER=N//20
POD="kubernetes-services"
ORDER=("blue","green","fault","switch")
TLS=("TLSv1.2","TLSv1.3")
ERRORS=(ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,OverflowError,RecursionError)


def check(test):
    if not test:
        raise ValueError("unverified")


def regular(path, cap=32*1024**2):
    check(not path.is_symlink() and path.is_file() and path.stat().st_size<=cap)
    raw=path.read_bytes()
    check(len(raw)<=cap)
    return raw


def verified_module(path):
    raw=regular(path,256*1024)
    check(sha256(raw).hexdigest()==HASH)
    module=types.ModuleType("frozen_verifier")
    exec(compile(raw,"traffic/verify.py","exec"),module.__dict__)
    return module


def integer(x):
    return type(x) is int and x>=0


def quantiles(xs):
    if not xs:
        return None
    v=sorted(xs)
    return {str(k):v[(len(v)*k+99)//100-1] for k in (50,95,99,100)}


def issue(book,category,rid=None):
    if rid and re.fullmatch(r"M[0-9]{4}|L000|W[0-9]{3}",rid):
        category += ":"+rid
    book.add(category)


def verdict(fail,gaps):
    return "FAIL" if fail else "INCONCLUSIVE" if gaps else "PASS"


def journal(v,raw,role,plan,gaps):
    # Une chaîne interrompue interdit de conclure sur sa suite.
    # Les événements antérieurs restent utilisables si le fichier entier est scellé.
    events=[]
    prev="0"*64
    last=0
    for i,line in enumerate(raw.splitlines(keepends=True)):
        try:
            check(i<25000 and len(line)<65536 and line.endswith(b"\n"))
            row=v.parse(line)
            digest=row.pop("hash")
            check(row["role"]==role and row["run"]==plan["run"] and row["scope"]==plan["scope"])
            check(integer(row["seq"]) and row["seq"]==i and row["prev"]==prev and digest==v.digest(v.encode(row)))
            check(all(integer(row[k]) for k in ("lo","hi","utc")) and 0<row["lo"]<=row["hi"]
                  and row["lo"]>=last and row["utc"]>0)
            check(type(row["data"]) is dict and type(row["kind"]) is str and (i==0)==(row["kind"]=="open"))
            check(not events or events[-1]["kind"]!="close")
            if row["kind"]=="close":
                check(row["data"]["previous"]==i)
            events.append(row)
            last=row["hi"]
            prev=digest
        except ERRORS:
            gaps.add(role+"_chain")
            break
    if len(events)<2 or events[-1]["kind"]!="close":
        gaps.add(role+"_unclosed")
    return events


def read(v,root,seal,mode,gaps):
    check(root.is_dir() and not root.is_symlink() and re.fullmatch("[a-f0-9]{64}",seal))
    raw=regular(root/"pins.json",65536)
    check(v.digest(raw)==seal)
    pins=v.parse(raw)
    check(type(pins) is dict and len(pins)<=100)
    def verified(name):
        blob=regular(root/name)
        check(v.digest(blob)==pins[name])
        return blob
    plan=v.parse(verified("plan.json"))
    check(plan["mode"]==mode and plan["scope"] in (v.LOCAL,POD) and integer(plan["start_ns"])
          and plan["duration_s"]==(10 if mode=="fault" else 110) and
          re.fullmatch("[a-z0-9-]{1,60}",plan["run"]))
    logs={}
    for role in (v.ROLES if plan["scope"]==v.LOCAL else ("stable","backend")):
        try:
            logs[role]=journal(v,verified(role+".jsonl"),role,plan,gaps)
        except ERRORS:
            logs[role]=[]
            gaps.add(role+"_unsealed_or_absent")
    return plan,logs


def first_result(v,plan,task,events,fail,gaps):
    """La première tentative reste visible même si une seconde a réussi."""
    rid,kind,delay,method,path,body,expected=task
    start=plan["start_ns"]
    due=start+delay
    fault=plan["mode"]=="fault" and rid=="W004"
    row=dict(id=rid,kind=kind,due_ns=delay,emitted=False,first="UNKNOWN",latency_ns=None,success_ns=None)
    def bad(msg):
        issue(fail,msg,rid)
    def gap(msg):
        issue(gaps,msg,rid)
    for name in ("dispatch","connected","sent","headers","result"):
        if len(events["generator",name])>1:
            if name in ("dispatch","connected","sent"):
                bad("repeated_"+name)
            else:
                gap("duplicate_"+name)
    ds=events["generator","dispatch"]
    if not ds:
        gap("dispatch")
        return row
    first=ds[0]
    meta=first["data"]
    if not (meta.get("due_ns")==due and meta.get("client")==kind and meta.get("method")==method and
            meta.get("path")==path and meta.get("body")==v.digest(body)):
        gap("dispatch_identity")
        return row
    if not 0<=first["lo"]-due<=JITTER:
        bad("dispatch_jitter")
    # Une seconde émission concurrente empêche de rattacher les résultats ambigus.
    until=ds[1]["seq"] if len(ds)>1 else float("inf")
    def before(k):
        return [r for r in events["generator",k] if first["seq"]<r["seq"]<until]
    sent=before("sent")
    if sent:
        wire=sent[0]["data"].get("wire_ns")
        if integer(wire) and first["hi"]<=wire<=sent[0]["lo"]:
            row["emitted"]=True
            if not 0<=wire-due<=JITTER:
                bad("wire_jitter")
        else:
            gap("wire_clock")
    headers=before("headers")
    if headers:
        status=headers[0]["data"].get("status")
        if type(status) is int and status!=(400 if fault else 200):
            bad("first_http")
    terminals=before("result")
    if not terminals:
        gap("terminal")
        return row
    result=terminals[0]
    d=result["data"]
    end=d.get("end_ns")
    if not integer(end) or not first["hi"]<=end<=result["lo"]:
        gap("result_clock")
        return row
    status=d.get("status")
    ack=d.get("first_ns") if kind=="long" else end
    if fault:
        if status==400 and d.get("stage")=="validation" and d.get("cause")=="http_status" and d.get("body")==v.digest(expected):
            row["first"]="EXPECTED_ERROR"
        else:
            bad("fault_not_detected")
    elif d.get("cause") in ("timeout","tls","refused","reset","http","io","keep_closed","identity",
                              "http_status","destination","content","beat","stream_excess","body_size"):
        row["first"]="FAILED"
        bad("first_client_error")
    elif type(status) is int and status!=200:
        row["first"]="FAILED"
        bad("first_http")
    elif d.get("stage")!="done" or d.get("cause") is not None or not integer(status):
        gap("generator_or_interrupted")
    elif d.get("body")!=v.digest(expected):
        gap("contradictory_content")
    elif not integer(ack) or not due<=ack<=end or not sent or not headers:
        gap("client_timeline")
    else:
        row["latency_ns"]=ack-due
        if ack-due>N:
            bad("first_sla")
            row["first"]="FAILED"
        else:
            row.update(first="OK",success_ns=end-start)
    if sent and headers:
        s,h=sent[0],headers[0]
        if not (s["seq"]<h["seq"]<result["seq"] and d.get("source_port")==s["data"].get("source_port")
                and d.get("first_ns")==h["data"].get("first_ns") and d.get("status")==h["data"].get("status")):
            gap("client_join")
    return row


def sessions(task,events,seen,local,fail,gaps):
    rid,kind=task[:2]
    first_hop="backend" if kind=="witness" else "stable"
    def gap(reason):
        issue(gaps,reason,rid)
    def bad(reason):
        issue(fail,reason,rid)
    for role in ("stable","backend","blue","green"):
        for stage in ("request","response","upstream","route"):
            if len(events[role,stage])>1:
                bad("duplicate_"+role+"_"+stage)
        if events[role,"error"]:
            bad(role+"_request_error")
        status=events[role,"response"]
        if status and type(status[0]["data"].get("status")) is int:
            if status[0]["data"]["status"]!=(400 if seen["fault"] and rid=="W004" else 200):
                bad(role+"_http")
    if not events[first_hop,"request"]:
        gap(first_hop+"_request")
        return
    request=events[first_hop,"request"][0]
    info=request["data"]
    port=info.get("client_port")
    con=info.get("connection")
    tls=info.get("tls")
    if not (integer(port) and 0<port<65536 and integer(con) and con>0 and
            (tls is None if kind=="witness" else tls in TLS)):
        gap("socket_identity")
        return
    if local and kind=="witness" and events["stable","request"]:
        bad("witness_routed")
    if not local and kind=="witness":
        return
    slot=(int(rid[1:])//2)%4 if kind=="keep" else None
    identity=(con,port,tls)
    owner=("slot",slot) if slot is not None else ("single",rid)
    previous=seen["owners"].setdefault((first_hop,con),owner)
    if previous!=owner:
        bad("connection_shared")
    new=True
    if slot is not None:
        new=slot not in seen["lanes"]
        initial=seen["lanes"].setdefault(slot,identity)
        if initial[0]!=con:
            bad("keep_reconnect")
        elif initial!=identity:
            gap("keep_socket_contradiction")
        if slot in seen["last"] and request["seq"]<=seen["last"][slot]:
            gap("keep_order")
        seen["last"][slot]=request["seq"]
        seen["calls"][slot]+=1
    if not local:
        return
    connections=events["generator","connected"]
    if len(connections)!=int(new):
        if connections and not new:
            bad("client_reconnect")
        else:
            gap("connected_count")
    elif new:
        c=connections[0]
        if c["data"].get("source_port")!=port or c["data"].get("tls")!=tls:
            gap("tls_or_port")
        if not events["generator","sent"] or c["seq"]>=events["generator","sent"][0]["seq"]:
            gap("connected_order")
    # Le port source seul peut être réutilisé après fermeture. L'ordinal est local au serveur.
    if kind!="witness":
        for hop in ("backend","blue","green"):
            for r in events[hop,"request"]:
                con=r["data"]["connection"]
                if not integer(con) or not con:
                    gap("relay_connection")
                elif (hop,con) in seen["owners"]:
                    bad("upstream_connection_reused")
                seen["owners"][hop,con]=("hop",rid)

def routing(plan,logs,fail,gaps):
    phase=0
    cut=None
    last_blue=None
    first_green=None
    for event in logs["stable"]:
        kind=event["kind"]
        d=event["data"]
        if kind=="command":
            if (plan["mode"]!="switch" or phase>=3 or d.get("seq")!=phase+1 or
                d.get("action")!=("revoke","switch","retire")[phase] or d.get("run")!=plan["run"]):
                gaps.add("command_inconsistent")
                return {}
            phase+=1
            if phase==2:
                cut=event["seq"]
        elif kind=="route":
            expected="green" if phase>=2 or plan["mode"]=="green" else "blue"
            if d.get("pool") not in ("blue","green"):
                gaps.add("missing_color")
            elif d["pool"]!=expected:
                fail.add("route_after_cut_or_wrong_color")
            if d.get("revision")!=phase:
                gaps.add("route_revision")
            if d.get("pool")=="blue":
                last_blue=event["seq"]
            elif first_green is None:
                first_green=event["seq"]
        elif kind=="command_error":
            fail.add("command_error")
    if plan["mode"]=="switch" and (phase!=3 or last_blue is None or first_green is None):
        gaps.add("incomplete_switch")
    return dict(cut_seq=cut,last_blue_admission_seq=last_blue,first_green_admission_seq=first_green)


def stream(events,role,fail,gaps):
    beats=events[role,"beat"]
    indexes=[event["data"].get("index") for event in beats]
    if indexes!=list(range(49)):
        gaps.add(role+"_beats_incomplete")
    pauses=[b["lo"]-a["hi"] for a,b in zip(beats,beats[1:]) if integer(a["data"].get("index"))
            and b["data"].get("index")==a["data"]["index"]+1]
    if pauses and max(pauses)>N:
        fail.add(role+"_pause")
    return dict(observed=len(beats),max_adjacent_lower_ns=max(pauses,default=None))


def audit(v,root,seal,mode):
    fail,gaps=set(),set()
    result=dict(mode=mode,scope=None,first_attempts=[],parent=None,not_in_main=True)
    try:
        plan,logs=read(v,root,seal,mode,gaps)
        local=plan["scope"]==v.LOCAL
        result.update(scope=plan["scope"],run_sha256=v.digest(plan["run"].encode()))
        tasks=list(v.schedules(mode))
        index={task[0]:defaultdict(list) for task in tasks}
        for role,rows in logs.items():
            for event in rows:
                rid=event["data"].get("id")
                if rid is not None:
                    if rid not in index:
                        gaps.add("unexpected_id")
                    else:
                        index[rid][role,event["kind"]].append(event)
                elif event["kind"] not in ("open","close","command","intent","exit","ready"):
                    gaps.add(role+"_process_event")
        result["routing"]=routing(plan,logs,fail,gaps)
        if not local:
            gaps.update(("unobserved_client","unobserved_ingress","no_runtime_proof"))
        seen=dict(lanes={},owners={},last={},calls=Counter(),fault=mode=="fault")
        for task in tasks:
            rid=task[0]
            group=index[rid]
            try:
                if local:
                    result["first_attempts"].append(first_result(v,plan,task,group,fail,gaps))
                sessions(task,group,seen,local,fail,gaps)
            except ERRORS:
                issue(gaps,"row_shape",rid)
        result["keep_calls"]=[seen["calls"][k] for k in range(4)]
        if mode!="fault":
            roles=["stable","backend"]+(["generator"] if local else [])
            result["stream"]={r:stream(index["L000"],r,fail,gaps) for r in roles}
        if local:
            # L'outil gelé demeure seul responsable du contrôle exhaustif du contenu et des relais.
            try:
                native,report,_,_=v.review(root,seal)
                result["parent"]=native["verdict"]
                if native["verdict"]!=("detected" if mode=="fault" else "passed"):
                    gaps.add("incomplete_parent_contract")
                if any(r.get("verification_error") in ("sla","stream_pause","keep_reconnect","connection_reused")
                       for r in report):
                    fail.add("parent_confirmed_violation")
            except ERRORS:
                gaps.add("parent_unverifiable")
            main=[r for r in result["first_attempts"] if r["kind"] in ("new","keep")]
            witness=[r for r in result["first_attempts"] if r["kind"]=="witness"]
            for field,rows in (("main",main),("witness",witness)):
                result[field]=dict(planned=(4 if field=="main" else 1)*plan["duration_s"],
                                   emitted=sum(r["emitted"] for r in rows),
                                   outcomes=dict(Counter(r["first"] for r in rows)))
            good=sorted(r["success_ns"] for r in main if r["first"]=="OK")
            end=plan["duration_s"]*N
            spans=[b-a for a,b in zip([0]+good,good+[max(end,good[-1] if good else end)])]
            result["completion_gaps"]=dict(max_observed_ns=max(spans),over_500ms=sum(v>N//2 for v in spans),
                                           interpretation="observed_only" if gaps else "complete")
            if mode=="fault" and not any(r["first"]=="EXPECTED_ERROR" for r in witness):
                gaps.add("missing_fault_control")
        else:
            result["main"]=dict(planned=440,emitted=None,outcomes=None)
    except ERRORS:
        gaps.add("unusable_input_or_seal")
    result.update(verdict=verdict(fail,gaps),violations=sorted(fail),gaps=sorted(gaps))
    return result


def compare(runs):
    # L'appariement est par même rang et même type. Aucun bootstrap par requête.
    result={}
    if not all(name in runs and runs[name].get("scope")=="loopback-relays-no-kubernetes"
               for name in ("blue","green","switch")):
        return None
    candidate={row["id"]:row for row in runs["switch"]["first_attempts"]}
    for name in ("blue","green"):
        baseline={row["id"]:row for row in runs[name]["first_attempts"]}
        result[name]={}
        for kind,n in (("keep",220),("new",220),("witness",110),("long",1)):
            pairs=[(base,candidate[rid]) for rid,base in baseline.items() if base["kind"]==kind and
                   rid in candidate and candidate[rid]["kind"]==kind and candidate[rid]["due_ns"]==base["due_ns"]]
            lost=[b["id"] for a,b in pairs if a["first"]=="OK" and b["first"]=="FAILED"]
            both=[(a,b) for a,b in pairs if a["first"]==b["first"]=="OK"]
            changes=[b["latency_ns"]-a["latency_ns"] for a,b in both]
            result[name][kind]=dict(planned=n,matched=len(pairs),both_ok=len(both),new_failures=lost,
                                    paired_delta_ns=quantiles(changes),not_both_ok_or_missing=n-len(both))
    return result


def suite(v,root,seal):
    fail,gaps=set(),set()
    runs={}
    try:
        check(root.is_dir() and not root.is_symlink() and not (root/"logs").is_symlink())
        raw=regular(root/"sequence.jsonl",65536)
        check(v.digest(raw)==seal)
        rows=v.exact(raw)
        expected=[(k,event) for k in ORDER for event in ("start","end","replay")]
        if [(r.get("mode"),r.get("event")) for r in rows]!=expected:
            gaps.add("order_or_coverage")
        if any(not integer(r["mono_ns"]) or r["scope"]!=v.LOCAL for r in rows) or any(
                y["mono_ns"]<x["mono_ns"] for x,y in zip(rows,rows[1:])):
            gaps.add("registry_time_or_scope")
        for name in ORDER:
            attempts=[i for i,r in enumerate(rows) if r.get("mode")==name and r.get("event")=="start"]
            if len(attempts)>1:
                fail.add("repeated_condition_"+name)
            if not attempts:
                gaps.add("not_run_"+name)
                continue
            pos=attempts[0]
            if pos+1>=len(rows) or (rows[pos+1].get("mode"),rows[pos+1].get("event"))!=(name,"end"):
                gaps.add("first_not_closed_"+name)
                continue
            close=rows[pos+1]
            trial=audit(v,root/"logs"/name,close.get("seal"),name)
            runs[name]=trial
            if trial["verdict"]=="FAIL":
                fail.add("failed_"+name)
            if trial["verdict"]=="INCONCLUSIVE" or trial["scope"]!=v.LOCAL:
                gaps.add("unconfirmed_"+name)
            if close.get("status")!=0 or pos+2>=len(rows) or rows[pos+2].get("status")!=0:
                gaps.add("command_status_"+name)
        if len(set(r.get("run_sha256") for r in runs.values()))!=len(runs):
            gaps.add("session_reused")
    except ERRORS:
        gaps.add("unusable_registry_or_seal")
    comparison=compare(runs)
    return dict(scope=v.LOCAL,verdict=verdict(fail,gaps),violations=sorted(fail),gaps=sorted(gaps),
                attempts=runs,paired=comparison,not_in_main=True)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("condition",choices=ORDER+("suite",))
    parser.add_argument("root",type=Path)
    parser.add_argument("seal")
    parser.add_argument("destination",type=Path)
    parser.add_argument("--verifier",type=Path,default=Path("/opt/parent/verify.py"))
    args=parser.parse_args()
    try:
        v=verified_module(args.verifier)
        report=(suite(v,args.root,args.seal) if args.condition=="suite"
                else audit(v,args.root,args.seal,args.condition))
        args.destination.mkdir(mode=0o700,exist_ok=False)
        with (args.destination/"continuity.json").open("xb") as out:
            out.write(json.dumps(report,sort_keys=True,allow_nan=False,separators=(",",":")).encode()+b"\n")
    except ERRORS:
        print("INCONCLUSIVE:INPUT_OR_DESTINATION")
        return 2
    print(report["verdict"])
    return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[report["verdict"]]


if __name__=="__main__":
    raise SystemExit(main())
