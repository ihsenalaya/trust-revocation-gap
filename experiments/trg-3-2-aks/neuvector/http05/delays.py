"""HTTP05. Intervals in ns; private input decoded only after the parent replay."""
import base64
from pathlib import Path
import re
import types

import edition as E
from build import need,sha,replace

EPS=5_000_000
NV_REPLAY="edf7fd8c19d0fcf6d74f45cc620b59f82503d5db52c2f7f7ef23b197a495f8f0"
META="run arm action raw_sha256".split()
CPU="engine_cpu_ns engine_peak_rss_bytes adapter_cpu_ns adapter_peak_rss_bytes total_cpu_ns peak_sum_rss_bytes".split()
INTERVALS=("issued_from_command independent_get_end_from_issue detection_from_signal detection_from_issue "
           "decision_from_detection decision_from_signal decision_from_send journal_from_decision "
           "decision_to_command activation_local activation_from_decision observed_from_decision "
           "first_from_decision confirmation_from_decision first_from_signal confirmation_from_signal "
           "command_to_confirmation").split()
NV=("decision_to_commit commit_to_adapter snapshot1 nv_lookup snapshot2 decision_to_patch_intent "
    "patch_request nv_readback snapshot3 decision_to_observed").split()
NV.extend(f"k{i}_{k}" for i in (1,2,3) for k in ("journal1","parallel5","journal2"))
NV_KEYS=[k+"_ns" for k in NV]+["nv_lookups","nv_action_cpu_ns"]
FIELDS=META+CPU+["generation","send_lag_ns"]+[k+"_"+s+"_ns" for k in INTERVALS for s in ("lo","hi")]+NV_KEYS

def nv_reader(P):
    path=E.LAB/"results/nvdelay/replay.py"
    raw=path.read_bytes().replace(b"\r\n",b"\n")
    need(sha(raw)==NV_REPLAY,"bridge_reader")
    # Keep 1-5-1 verification per snapshot. Only the *readback* lookups
    # can repeat (up to 8, authenticated by verify_bridge in the parent).
    s=raw.decode()
    s=replace(s,'expected = ["read", "read", "config", op, "read", "read", "config"]',
        '''count=seen["calls"]
    check(type(count) is int and 7<=count<=28 and (count-4)%3==0,"readback_count")
    expected = ["read", "read", "config", op]+["read", "read", "config"]*((count-4)//3)''')
    s=replace(s,"len(log) == 15","len(log) == 1+2*count")
    s=replace(s,'log[13]["end"]','log[-2]["end"]')
    s=replace(s,"    return out\n",'''    out["nv_lookups"]=(count-4)//3
    out["nv_action_cpu_ns"]=seen["adapter_cpu_ns"]
    return out
''')
    # No import of the HTTP04 pair reader.
    s=s[s.index("def series("):s.index("def render(")]
    context={k:getattr(P,k) for k in ("L","A","EPS","lines","decode","check","sha")}
    exec(compile(s,str(path),"exec"),context)
    return context["series"]

def phases(P,archive,aks,checked):
    row=checked["row"]
    run=row["id"]
    common=dict(run=run,arm=row["arm"],raw_sha256=row["raw_sha256"],**{k:row[k] for k in CPU})
    if row["stimulus"]=="control":return [dict(common,action="none")]
    files=P.L.archive(base64.b64decode(archive["left"],validate=True),archive["sha256"],run)
    doc,cfg=P.L.clock_config(files)
    clocks,_=P.L.clock_logs(files,run)
    beams,_,logs,_=P.L.derive_http(files,doc,clocks)
    controller,proofs=P.L.controllers(files,cfg)
    start=P.decode(files["start.json"])
    _,events=P.R.decisions(controller,proofs,dict(config=cfg),checked["root"],doc["position"],start)
    need(len(events)==2,"decisions")
    key="pilot/notify/review_event.py"
    timing=E.module(E.extra(key),E.LAB/key)
    need(timing.EPS==P.EPS==EPS,"clock")
    p2=P.R.reader(aks)
    groups=p2.streams(beams,doc["position"]["placement"])
    target=groups["target"]
    out=[]
    for op,ev in zip(("withdraw","restore"),events,strict=True):
        restore=op=="restore"
        result=dict(common,action=op)
        base=timing.phase(files,ev,logs,P,restore)
        result.update(generation=base["generation"],send_lag_ns=base["send_lag_ns"])
        def interval(field,value):
            need(field in INTERVALS,"field")
            if value is not None:
                lo,hi=value
                need(type(lo) is type(hi) is int and lo<=hi,"chronology")
                result[field+"_lo_ns"]=lo
                result[field+"_hi_ns"]=hi
        for field in INTERVALS:
            if field+"_ns" in base:interval(field,base[field+"_ns"])
        if row["arm"]=="NeuVector":
            d=nv_reader(P)(files,archive["sha256"],op)
            need(d["action"]==op and d["raw_sha256"]==common["raw_sha256"],"bridge")
            result.update({k:d[k] for k in NV_KEYS})
            command=timing.delta(d["decision_to_patch_intent_ns"],0)
            interval("observed_from_decision",timing.delta(d["decision_to_observed_ns"],0))
        else:
            command=base["propagation_ns"]  # receipt by /http, not an inferred exec start
        interval("decision_to_command",command)
        t0=ev["utc_ns"]
        signal=start+(65 if restore else 5)*P.S
        window=target[260:] if restore else target[20:260]
        seq=p2.five([x for x in window if x["start"][0]>t0+P.EPS],{"OK"} if restore else p2.LOSSES)
        if seq:
            for tag,item in (("first",seq[0]),("confirmation",seq[-1])):
                lo,hi=item["end"]
                interval(tag+"_from_decision",(lo-t0-P.EPS,hi-t0+P.EPS))
                interval(tag+"_from_signal",(lo-signal-P.EPS,hi-signal+P.EPS))
            if command:
                interval("command_to_confirmation",(result["confirmation_from_decision_lo_ns"]-command[1],
                                                   result["confirmation_from_decision_hi_ns"]-command[0]))
        out.append(result)
    return out

def validate(record,arm,action):
    """Check all algebra still visible in the aggregate. Does not verify signatures."""
    need(set(record)==set(FIELDS) and record["action"]==action and
         all(record[k]==arm[k] for k in ("run","arm","raw_sha256")),"phase_identity")
    q=dict(record)
    for k in FIELDS[len(META):]:
        v=q[k]
        need(v=="" or re.fullmatch(r"-?(?:0|[1-9][0-9]{0,19})",v),"numeric")
        q[k]=int(v) if v else None
    need(all(q[k]==arm[k] for k in CPU),"cost_link")
    if action=="none":
        need(arm["stimulus"]=="control" and all(q[k] is None for k in FIELDS[len(CPU)+len(META):]),"control_delay")
        return q
    need(action in ("withdraw","restore") and arm["stimulus"]=="quarantine" and
         0<q["generation"] and 0<=q["send_lag_ns"]<=50_000_000,"signal")
    def span(field):
        a,b=q[field+"_lo_ns"],q[field+"_hi_ns"]
        need((a is None)==(b is None) and (a is None or a<=b),"interval")
        return None if a is None else (a,b)
    for k in INTERVALS:span(k)
    def pair(k):
        a,b=span(k)
        need(b-a==4*EPS,"clock_width")
        return a+2*EPS
    skew=pair("decision_from_signal")
    need(pair("decision_from_send")==skew-q["send_lag_ns"]>=0 and span("journal_from_decision")[0]>=0,"delay")
    for k in ("issued_from_command","independent_get_end_from_issue"):pair(k)
    if span("detection_from_signal"):
        need(pair("detection_from_signal")<=skew and span("decision_from_detection")[0]>=0 and
             pair("detection_from_issue")==pair("detection_from_signal")-q["send_lag_ns"]-pair("issued_from_command"),"detection")
    else:need(span("decision_from_detection")==span("detection_from_issue")==None,"detection_absent")
    wd=action=="withdraw"
    if wd:
        need(skew==arm["decision_after_signal_ns"] and span("first_from_decision")==
             (None if arm["stable_censored"] else (arm["stable_start_lo_ns"],arm["stable_start_hi_ns"])),"loss")
    key="confirmed" if wd else "recovery"
    expected=arm[key+"_lo_ns"],arm[key+"_hi_ns"]
    confirmed=span("confirmation_from_decision")
    need((confirmed or (None,None))==expected,"confirmation")
    for k in ("first","confirmation"):
        decision=span(k+"_from_decision")
        signal=span(k+"_from_signal")
        need(bool(confirmed)==bool(decision) and signal==(tuple(x+skew for x in decision) if decision else None),"signal_time")
    if confirmed:need(span("first_from_decision")[1]<=confirmed[0],"five")
    command=span("decision_to_command")
    command_delta=(confirmed[0]-command[1],confirmed[1]-command[0]) if confirmed and command else None
    need(span("command_to_confirmation")==command_delta,"command_delta")
    if arm["arm"]=="TRG32":
        need(all(q[k] is None for k in NV_KEYS) and span("observed_from_decision") is None,"foreign_bridge")
        local=span("activation_local")
        observed=span("activation_from_decision")
        need(bool(local)==bool(observed)==bool(command),"activation")
        if command:
            need(local[0]>=0 and observed==(command[0]+local[0],command[1]+local[1]),"activation_link")
    else:
        need(span("activation_local")==span("activation_from_decision")==None and
             all(q[k] is not None and q[k]>=0 for k in NV_KEYS) and 1<=q["nv_lookups"]<=8,"bridge_fields")
        intent=pair("decision_to_command")
        observed=pair("observed_from_decision")
        need(intent==q["decision_to_patch_intent_ns"]==sum(q[k+"_ns"] for k in NV[:5]) and
             observed==q["decision_to_observed_ns"]==intent+sum(q[k+"_ns"] for k in NV[6:9]),"patch_timing")
        if wd:need(intent==arm["nv_dispatch_ns"] and observed==arm["nv_observed_ns"],"bridge_totals")
        for i in range(1,4):
            need(sum(q["k%d_%s_ns"%(i,k)] for k in ("journal1","parallel5","journal2"))
                 <=q["snapshot%d_ns"%i]+2*EPS,"kube_reads")
    return q
