# SPDX-License-Identifier: Apache-2.0
"""Relecture fermée du contrôle de joignabilité q1. Aucune API ni lecture de fichiers."""
from collections import Counter, defaultdict
import re

S=1_000_000_000
P=250_000_000
D=180_000_000
GAP=2*P
ROLES=("target","witness","client")
FLOWS=("target_new","witness_new","target_keep","witness_keep")
STATUSES={"ok","timeout","refused","closed","invalid_reply","io_error","skipped","late","probe_error"}


def require(ok,reason):
    if not ok:
        raise ValueError(reason)


def digest(x):
    require(type(x) is str and re.fullmatch("[0-9a-f]{64}",x),"identity_format")
    return x


def bounds(event,api=False):
    a=event["lo_ns" if api else "mono_lo_ns"]
    b=event["hi_ns" if api else "mono_hi_ns"]
    require(all(type(v) is int and v>0 for v in (a,b,event["utc_ns"])) and a<=b,"clock")
    return a,b


def fence(record,op,ids):
    after="target" if op=="block" else "disabled"
    before="disabled" if op=="block" else "target"
    require(record["operation"]==op and record["ok"] is True and record["reason"]=="ok"
            and record["mode"]==after and record["placement"]=="target_witness_same_client_inter"
            and record["restore_eligible"] is (op=="block"),"fence_state")
    events=record["events"]
    require(len(events)==9,"fence_length")
    sequence=list(ROLES)+["fence"]*3+list(ROLES)
    stamp=bounds(record["started"],True)[1]
    for i,(ev,role) in enumerate(zip(events,sequence)):
        require(ev["verb"]==("PATCH" if i==4 else "GET") and ev["resource"]=="q1-"+role and
                ev["status"]==200,"fence_http")
        for field in ("before","headers","after"):
            lo,hi=bounds(ev[field],True)
            require(lo>=stamp,"fence_order")
            stamp=hi
        digest(ev["rv_sha256"])
        uid=digest(ev["uid_sha256"])
        if role=="fence":
            require(ev["mode"]==(before if i==3 else after),"fence_selector")
        else:
            require(ev["role"]==role and ev["phase"]=="Running" and ids[role]==uid,"fence_pod")
    require(stamp<=bounds(record["ended"],True)[0],"fence_end")
    old,patch,read=events[3:6]
    require(old["uid_sha256"]==patch["uid_sha256"]==read["uid_sha256"] and
            old["rv_sha256"]!=patch["rv_sha256"]==read["rv_sha256"],"fence_revision")
    return dict(uid=patch["uid_sha256"],previous=old["rv_sha256"],current=patch["rv_sha256"],
                start_ns=record["started"]["lo_ns"],end_ns=record["ended"]["hi_ns"],
                patch_ns=[patch["before"]["lo_ns"],patch["after"]["hi_ns"]])


def point(row,patch):
    def elapsed(key):
        if key not in row:
            return None
        a,b=bounds(row[key])
        return [a-patch[1],b-patch[0]]
    return dict(number=row["number"],tick=row["tick"],status=row["status"],phase=row["phase"],
                fresh=row["fresh"],client_conn=row["client_conn"],server_conn=row.get("server_conn"),
                start_from_patch_ns=elapsed("start"),sent_from_patch_ns=elapsed("sent"),
                received_from_patch_ns=elapsed("received"),end_from_patch_ns=elapsed("end"))


def run5(rows,code,patch):
    run=[]
    for row in rows:
        if run and (row["tick"]!=run[-1]["tick"]+1 or
                    row["start"]["mono_hi_ns"]-run[-1]["start"]["mono_lo_ns"]>GAP):
            run=[]
        if row["status"]!=code:
            run=[]
            continue
        run.append(row)
        if len(run)==5:
            return dict(numbers=[e["number"] for e in run],first=point(run[0],patch),
                        fifth=point(run[-1],patch))
    return None


def window(rows,a,b):
    # Le dénominateur des créneaux, des émissions et des réponses entièrement
    # observées diffère lorsque l'intervalle de mesure coupe un échange.
    scheduled=[x for x in rows if a<=x["scheduled_ns"]<b]
    attempted=[x for x in rows if x["attempted"] and a<=x["start"]["mono_lo_ns"]
               and x["start"]["mono_hi_ns"]<b]
    full=[x for x in attempted if x["end"]["mono_hi_ns"]<b]
    starts=[a]+[x["start"]["mono_hi_ns"] for x in attempted]+[b]
    gaps=[right-left for left,right in zip(starts,starts[1:])]
    holes=[x["number"] for x in scheduled if not x["attempted"]]
    report=dict(scheduled=len(scheduled),attempted=len(attempted),complete=len(full),
        overlap=len(attempted)-len(full),skipped=holes,counts=dict(Counter(x["status"] for x in full)),
        new_attempts=sum(x["fresh"] for x in full),existing_attempts=sum(not x["fresh"] for x in full),
        new_successes=sum(x["fresh"] and x["status"]=="ok" for x in full),
        existing_successes=sum(not x["fresh"] and x["status"]=="ok" for x in full),
        max_gap_ns=max(gaps),gap_count=sum(g>GAP for g in gaps))
    return report,full


def inspect_flow(flow,rows,origin,b,r,problems):
    pre,initial=window(rows,origin,b["start_ns"])
    left=b["end_ns"]
    right=min(left+60*S,r["start_ns"])
    blocked,during=window(rows,left,right)
    recovery,post=window(rows,r["end_ns"],r["end_ns"]+15*S)
    if any(w["skipped"] or w["gap_count"] for w in (pre,blocked,recovery)):
        problems.add("sampling_gap")
    baseline=len(initial)>=120 and all(x["status"]=="ok" for x in initial)
    baseline=baseline and (flow.endswith("_new") or pre["new_attempts"]==1)
    if not baseline:
        problems.add("baseline")
    ref=b["patch_ns"]
    losses=[x for x in during if x["status"] in ("timeout","closed","refused","io_error")]
    successes=[x for x in during if x["status"] in ("ok","late")]
    five=run5(during,"timeout",ref)
    restored=run5(post,"ok",r["patch_ns"])
    old=[x for x in rows if x["status"]=="ok" and x["end"]["mono_hi_ns"]<ref[0]]
    old_id=old[-1]["client_conn"] if old and flow.endswith("_keep") else None
    def carried(row):
        return old_id is not None and not row["fresh"] and row["client_conn"]==old_id
    boundary_replies=[x["number"] for x in rows if x["status"] in ("ok","late") and
        x["start"]["mono_hi_ns"]<left<=x["received"]["mono_lo_ns"]<right]
    after_five=[x["number"] for x in successes if five and x["tick"]>five["fifth"]["tick"]]
    sent=[x for x in successes if x.get("send_start",{}).get("mono_lo_ns",-1)>=ref[1]]
    witness=[x for x in rows if x["scheduled_ns"]<r["end_ns"]+15*S]
    return dict(baseline=pre,blocked=blocked,recovery=recovery,baseline_ok=baseline,
        witness_continuous=(bool(witness) and all(x["status"]=="ok" for x in witness) and
             (flow.endswith("_new") or sum(x["fresh"] for x in witness)==1)) if flow.startswith("witness_") else None,
        first_loss=point(losses[0],ref) if losses else None,first_five=five,
        first_recovery_five=restored,last_success=point(successes[-1],ref) if successes else None,
        last_sent_success=point(sent[-1],ref) if sent else None,
        responses_to_prior_attempts=boundary_replies,success_after_five=after_five,
        baseline_connection=old_id,
        carried_attempts=sum(carried(x) for x in during),
        carried_successes=sum(carried(x) for x in successes),
        carried_recovery_successes=sum(carried(x) and x["status"]=="ok" for x in post),
        new_sessions=[x["number"] for x in rows if x["attempted"] and x["fresh"]]
                     if flow.endswith("_keep") else None)


def inspect(events,block,restore,out,issues):
    streams={r:[] for r in ROLES}
    for x in events:
        require(x["schema"]=="trg.aks.first.traffic/1" and x["role"] in ROLES,"event_schema")
        streams[x["role"]].append(x)
    ids={}
    sessions={}
    for role,rows in streams.items():
        require(bool(rows),"missing_role")
        rows.sort(key=lambda x:x["seq"])
        ids[role]=digest(rows[0]["uid_sha256"])
        sessions[role]=rows[0]["session"]
        require(re.fullmatch("[0-9a-f]{32}",sessions[role]),"session_format")
        last=0
        for seq,x in enumerate(rows,1):
            require(x["uid_sha256"]==ids[role] and x["session"]==sessions[role],"session_change")
            a,z=bounds(x)
            require(a>=last,"stream_clock")
            last=z
            if seq!=x["seq"]:
                issues.add("sequence_gap_or_duplicate")
    require(len(set(ids.values()))==len(set(sessions.values()))==3,"role_collision")
    b=fence(block,"block",ids)
    r=fence(restore,"restore",ids)
    require(b["uid"]==r["uid"] and b["current"]==r["previous"] and b["previous"]!=r["current"]
            and r["start_ns"]>b["end_ns"],"unlinked_fences")
    out.update(window_ns=dict(blocked=[b["end_ns"],min(b["end_ns"]+60*S,r["start_ns"])],
               recovery=[r["end_ns"],r["end_ns"]+15*S]),block=b,restore=r)
    if r["start_ns"]<b["end_ns"]+60*S:
        issues.add("short_block")
    service=defaultdict(dict)
    for role in ROLES[:2]:
        require(streams[role][0]["event"]=="listening" and streams[role][0]["port"]==8080,"listener")
        for x in streams[role][1:]:
            tag=x["event"]
            if tag in ("connection_end","server_end"):
                continue
            if tag not in ("received","responded"):
                issues.add("server_saturation_or_unknown")
                continue
            require(x["client_session"]==sessions["client"] and x["flow"] in FLOWS and
                    x["flow"].startswith(role+"_"),"server_session")
            seen=service[x["number"]]
            if tag in seen:
                issues.add("duplicate_server_evidence")
            seen[tag]=x
    rows=streams["client"]
    plan=rows[0]
    ticks=plan["ticks"]
    origin=plan["origin_ns"]
    require(plan["event"]=="planned" and plan["period_ns"]==P and plan["timeout_ns"]==D and
            plan["flows"]==list(FLOWS) and plan["peer_uids"]=={k:ids[k] for k in ROLES[:2]} and
            440<=ticks<=1200 and origin<b["start_ns"],"client_plan")
    if origin+ticks*P<r["end_ns"]+15*S:
        issues.add("short_recovery")
    if rows[-1]["event"]!="client_end" or rows[-1].get("completed") is not True:
        issues.add("client_incomplete")
    markers=[e for e in rows if e["event"] in ("baseline_ready","baseline_failed")]
    if len(markers)!=1 or markers[0]["event"]!="baseline_ready" or not (
            origin+30*S<=markers[0]["mono_lo_ns"]<=markers[0]["mono_hi_ns"]<=b["start_ns"]):
        issues.add("baseline_marker")
    per={f:[] for f in FLOWS}
    observed=set()
    for x in rows[1:]:
        if x["event"]!="sample":
            if x["event"] not in ("baseline_ready","baseline_failed","client_end"):
                issues.add("client_incident")
            continue
        flow=x["flow"]
        tick=x["tick"]
        n=x["number"]
        peer=flow.split("_")[0]
        require(flow in per and n==4*tick+FLOWS.index(flow)+1 and 0<=tick<ticks and
                x["scheduled_ns"]==origin+P*tick and x["peer_uid_sha256"]==ids[peer] and
                x["status"] in STATUSES and type(x["fresh"]) is bool and type(x["attempted"]) is bool,
                "sample")
        require(n not in observed,"duplicate_number")
        observed.add(n)
        per[flow].append(x)
        lo,hi=bounds(x["start"])
        require(hi>=x["scheduled_ns"] and x["lag_ns"]==hi-x["scheduled_ns"],"slot_clock")
        if not x["attempted"]:
            require(x["status"]=="skipped" and n not in service,"skipped")
            issues.add("skipped")
            continue
        stop=bounds(x["end"])
        require(hi<=stop[0] and stop[1]<=x["mono_lo_ns"] and stop[1]-hi==x["elapsed_ns"],"attempt_clock")
        if x["status"] in ("invalid_reply","io_error","probe_error","late","skipped"):
            issues.add("ambiguous_probe")
        if x["status"]=="timeout" and x["elapsed_ns"]<D:
            issues.add("early_timeout")
        if "sent" in x:
            require(hi<=bounds(x["send_start"])[0] and bounds(x["send_start"])[1]<=bounds(x["sent"])[0]
                    and bounds(x["sent"])[1]<=stop[0],"send_clock")
        if x["status"] in ("ok","late"):
            require(bounds(x["sent"])[1]<=bounds(x["received"])[0] and bounds(x["received"])[1]<=stop[0] and
                    (bounds(x["received"])[1]-hi<=D)==(x["status"]=="ok"),"reply_clock")
            found=service.get(n,{})
            if (x["server_session"]!=sessions[peer] or x["server_changed"] or
                set(found)!={"received","responded"} or found["received"]["seq"]>=found["responded"]["seq"] or
                any(y[c]!=x[c] for y in found.values() for c in ("flow","server_conn","server_index"))):
                issues.add("unlinked_success")
    if set(service)-observed:
        issues.add("orphan_server_request")
    for flow,group in per.items():
        if len(group)!=ticks:
            issues.add("missing_slot")
        last=None
        for x in group:
            if not x["attempted"]:
                continue
            reuse=last is not None and flow.endswith("_keep") and last["status"]=="ok"
            if x["fresh"]==reuse or x["client_conn"]!=((last["client_conn"] if last else 0)+int(not reuse)):
                issues.add("connection_discontinuity")
            if x["status"]=="ok":
                if x["server_index"]!=(last["server_index"]+1 if reuse else 1) or (
                    reuse and x["server_conn"]!=last["server_conn"]):
                    issues.add("server_discontinuity")
            if last is not None and (x["tick"]<=last["tick"] or
               x["start"]["mono_hi_ns"]-last["start"]["mono_hi_ns"]>GAP):
                issues.add("sampling_gap")
            last=x
        out["flows"][flow]=inspect_flow(flow,group,origin,b,r,issues)
    data=out["flows"]
    out["baseline_ok"]=all(v["baseline_ok"] for v in data.values()) and "baseline_marker" not in issues
    out["witness_ok"]=all(data[f]["witness_continuous"] for f in FLOWS if f.startswith("witness_"))
    out["recovered"]=all(v["first_recovery_five"] is not None for v in data.values())
    if not out["witness_ok"]:
        issues.add("witness_loss")
    if not out["recovered"]:
        issues.add("recovery_unconfirmed")
    targets=[data[f] for f in ("target_new","target_keep")]
    if not issues:
        if all(v["first_five"] and not v["success_after_five"] for v in targets):
            out["status"]="observed_loss"
        elif any(v["last_success"] for v in targets):
            out["status"]="reachable"
        else:
            issues.add("no_stable_series")


def assess(events,block,restore):
    """Appeler seulement après validation externe de l'horloge commune client/collecteur."""
    out=dict(schema="trg.aks.first.replay/1",status="inconclusive",causal="not_established",
             baseline_ok=False,witness_ok=False,recovered=False,flows={},window_ns={})
    issues=set()
    try:
        inspect(events,block,restore,out,issues)
    except (KeyError,IndexError,TypeError,ValueError,OverflowError) as exc:
        issues.add(str(exc) if type(exc) is ValueError and re.fullmatch("[a-z_]{1,60}",str(exc))
                   else "invalid_evidence")
    out["reasons"]=sorted(issues)
    return out
