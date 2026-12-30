# SPDX-License-Identifier: Apache-2.0
"""Rejeu P2 de service TCP. Ne conclut jamais à une cause ou à un rejet réseau."""
from collections import Counter, defaultdict
import re

S = 1_000_000_000
STEP = 250_000_000
TIMEOUT = 180_000_000
SKEW = 50_000_000  # tolérance de lancement, pas une borne inter-hôtes
N, MAIN = 380, 320
ROLES = ("target", "witness", "client")
FLOWS = ("in_new", "in_keep", "out_new", "out_keep", "win_new", "win_keep", "wout_new", "wout_keep")
STATUS = ("ok", "timeout", "closed", "refused", "invalid", "late", "io_error", "skipped")
APPS = ("sample", "received", "responded", "late_response")


class Invalid(Exception):
    pass


def need(test, code):
    if not test:
        raise Invalid(code)


def uint(value, minimum=0):
    return type(value) is int and minimum <= value < 2**63


def hexid(v, count=64):
    return type(v) is str and bool(re.fullmatch("[0-9a-f]{%d}" % count, v))


def stamp(v):
    need(type(v) in (tuple,list) and len(v)==3 and all(uint(t,1) for t in v) and v[0]<=v[2], "stamp")
    return v


def point(d):
    return stamp([d["lo_ns"], d["utc_ns"], d["hi_ns"]])


def ordered(*stamps):
    need(all(a[2] <= b[0] and a[1] <= b[1] for a,b in zip(stamps,stamps[1:])), "clock_order")


def roles(flow):
    other = "witness" if flow.startswith("w") else "target"
    return ("client",other) if "in_" in flow else (other,"client")


def outgoing(role):
    return [f for f in FLOWS if roles(f)[0]==role]


def check_fence(record, op, ids):
    old, new = ("disabled","target") if op=="block" else ("target","disabled")
    need(record["ok"] is True and record["operation"]==op and record["reason"]=="ok"
         and record["mode"]==new and record["restore_eligible"] is (op=="block")
         and record["placement"]=="target_witness_same_client_inter", "policy")
    target = (*ROLES, "fence", "fence", "fence", *ROLES)
    events = record["events"]
    need(len(events)==len(target), "policy_coverage")
    prev = point(record["started"])
    for i, (e, name) in enumerate(zip(events,target)):
        need(e["verb"]==("PATCH" if i==4 else "GET") and e["resource"]=="p2-"+name
             and e["status"]==200 and hexid(e["uid_sha256"]) and hexid(e["rv_sha256"]), "policy_event")
        ordered(prev,point(e["before"]),point(e["headers"]),point(e["after"]))
        prev = point(e["after"])
        if name=="fence":
            need(e["mode"]==(old if i==3 else new), "policy_mode")
        else:
            need(e["role"]==name and e["uid_sha256"]==ids[name] and e["ready"] is True
                 and e["phase"]=="Running", "pod_identity")
    ordered(prev, point(record["ended"]))
    first, patch, last = events[3:6]
    need(first["uid_sha256"]==patch["uid_sha256"]==last["uid_sha256"] and
         first["rv_sha256"]!=patch["rv_sha256"]==last["rv_sha256"], "policy_continuity")
    return first,patch,last


def chronology(origin, revoked, block, restore, ids):
    need(uint(origin,1) and all(hexid(ids[r]) for r in ROLES) and len({ids[r] for r in ROLES})==3,
         "identity")
    need(revoked["decision"]["State"]=="REVOKED" and revoked["decision"]["Action"]=="quarantine",
         "decision")
    rev0, rev1 = stamp(revoked["before"]),stamp(revoked["after"])
    first, patch, last = check_fence(block,"block",ids)
    before, undo, _ = check_fence(restore,"restore",ids)
    need(last["uid_sha256"]==before["uid_sha256"] and last["rv_sha256"]==before["rv_sha256"]
         and first["uid_sha256"] not in ids.values() and first["rv_sha256"]!=undo["rv_sha256"],
         "policy_continuity")
    ordered(rev0,rev1,point(block["started"]),point(block["ended"]),point(restore["started"]),
            point(restore["ended"]))
    need(origin < rev0[1] and point(undo["after"])[1] < origin+MAIN*STEP,"schedule")
    return rev0,rev1,point(patch["before"]),point(patch["after"]),point(undo["before"]),point(undo["after"])


def bounds(start, end):
    return [end[0]-start[2], end[2]-start[0]]


def group(five, period=False):
    for i in range(len(five)-4):
        rows = five[i:i+5]
        if rows[-1]["tick"]-rows[0]["tick"]!=4:
            continue
        if not period or rows[-1]["end"][0]-rows[0]["start"][2] >= S:
            return rows
    return None


def counts(rows):
    observed = Counter(x["status"] for x in rows)
    return dict(n=len(rows),attempted=sum(x["attempted"] for x in rows),
                not_ok=len(rows)-observed["ok"],by_status={s:observed[s] for s in STATUS})


def index(events, origin, ids):
    streams = {r:[] for r in ROLES}
    for e in events:
        need(e["schema"]=="trg.aks.p2first.tcp/1" and e["role"] in ROLES and uint(e["seq"],1),
             "event_schema")
        streams[e["role"]].append(e)
    plans, ends, sessions = {}, {}, {}
    for role, stream in streams.items():
        stream.sort(key=lambda e:e["seq"])
        need(len(stream)>=2 and stream[0]["event"]=="planned" and stream[-1]["event"]=="end",
             "stream_incomplete")
        plan, close = stream[0],stream[-1]
        plans[role],ends[role],sessions[role] = plan,close,plan["session"]
        need(hexid(sessions[role],32) and plan["start_ns"]==origin and plan["ticks"]==N
             and plan["main_ticks"]==MAIN and plan["recovery_ticks"]==N-MAIN and plan["port"]==8080
             and plan["period_ns"]==STEP and plan["timeout_ns"]==TIMEOUT
             and plan["flows"]==outgoing(role)
             and plan["peer_uids"]=={k:ids[k] for k in ROLES if k!=role}, "plan")
        lo,utc,hi = stamp(plan["anchor"])
        need(0<origin-utc<=30*S and hi-lo<=5_000_000 and plan["origin_ns"]==(lo+hi)//2+origin-utc,
             "anchor")
        prev = plan["anchor"]
        for i,e in enumerate(stream,1):
            need(e["seq"]==i and e["session"]==sessions[role] and e["uid_sha256"]==ids[role],
                 "sequence_identity")
            ordered(prev,stamp(e["instant"]))
            prev = e["instant"]
        need(close["completed"] is True and uint(close["accepted"]) and close["rejected"]==0 and
             close["instant"][0]>=plan["origin_ns"]+N*STEP+500_000_000, "stream_incomplete")
    need(len(set(sessions.values()))==3, "session_collision")
    tables = {k:{} for k in (*APPS,"response_timeout")}
    inbound, outbound = {}, {}
    auxiliary = Counter()
    for role, stream in streams.items():
        for e in stream[1:-1]:
            kind = e["event"]
            if kind in ("server_error","drain_error"):
                need(e["cause"]!="ValueError","protocol")
                auxiliary[kind]+=1
                continue
            need(kind in tables, "unexpected_event")
            number, flow = e["number"], e["flow"]
            need(uint(number,1) and uint(e["tick"]) and e["tick"]<N and flow in FLOWS,
                 "event_number")
            rank = FLOWS.index(flow)+1
            keep = flow.endswith("_keep")
            need(number==8*e["tick"]+rank and uint(e["conn"],1)
                 and e["conn"]==(rank if keep else number) and hexid(e["nonce"],32)
                 and int(e["nonce"][:8],16)==number and number not in tables[kind],"duplicate_or_nonce")
            src,dst = roles(flow)
            sender = kind in ("sample","late_response")
            remote = dst if sender else src
            need(role==(src if sender else dst) and e["peer_uid_sha256"]==ids[remote],"direction")
            peer_conn = e["peer_conn"]
            if peer_conn is None:
                need(kind=="sample" and e["peer_session"] is None,"peer_identity")
            else:
                need(uint(peer_conn,1) and peer_conn<=ends[dst]["accepted"]
                     and e["peer_session"]==sessions[remote], "peer_identity")
                # Le compteur d'acceptation est local au serveur.
                x,y = (src,e["conn"]),(dst,peer_conn)
                need(inbound.setdefault(y,x)==x and outbound.setdefault(x,y)==y,"reopened")
            tables[kind][number] = e
    need(len(tables["sample"])==8*N and len({r["nonce"] for r in tables["sample"].values()})==8*N,
         "sample_coverage")
    for role in ROLES:
        need(ends[role]["received_count"]==sum(e["role"]==role for e in tables["received"].values()),
             "server_count")
    return plans, ends, tables, auxiliary


def validate_flow(flow, plans, tables):
    src,dst = roles(flow)
    rank = FLOWS.index(flow)+1
    keep = flow.endswith("_keep")
    rows = []
    last, port, known, broken, rx_order = None,None,None,False,0
    for tick in range(N):
        number = tick*8+rank
        e, req, ack, late, drop = (tables[k].get(number) for k in (*APPS,"response_timeout"))
        fresh = tick==0 or not keep
        start,end = stamp(e["start"]),stamp(e["end"])
        due = plans[src]["origin_ns"]+tick*STEP
        limit = start[2]+TIMEOUT
        status = e["status"]
        need(e["scheduled_ns"]==due and e["lag_ns"]==start[2]-due and
             e["elapsed_ns"]==end[2]-start[2] and
             e["gap_ns"]==(None if last is None else start[2]-last), "sample_clock")
        need(e["fresh"] is fresh and type(e["attempted"]) is bool and status in STATUS, "sample_state")
        if rows:
            ordered(rows[-1]["instant"],start)
        stamps = [stamp(e[k]) for k in ("connected","send_start","sent","received") if e[k] is not None]
        ordered(start,*stamps,end,e["instant"])
        if e["attempted"]:
            need(not broken and e["phase"] in ("connect","send","response") and status!="skipped",
                 "attempt")
            need((e["phase"]=="response")==bool(e["sent"]) and
                 (e["phase"]!="connect")==bool(e["send_start"]) and
                 bool(e["connected"])==(fresh and e["phase"]!="connect") and
                 (fresh or e["phase"]!="connect"), "socket_phase")
            last = start[2]
            if keep and (status not in ("ok","timeout","late") or e["phase"]=="connect"):
                broken = True
        else:
            need(not stamps and ((broken and status=="closed" and e["phase"]=="persistent_lost") or
                 (status=="skipped" and e["phase"]=="schedule" and e["lag_ns"]>=STEP)), "false_attempt")
        if e["local_port"] is not None:
            need(uint(e["local_port"],1) and e["local_port"]<=65535, "port")
        need(not e["sent"] or e["local_port"] is not None, "port")
        if keep:
            if tick==0:
                port = e["local_port"]
            need(e["local_port"]==port, "persistent_port")
            if known is not None:
                need(e["peer_conn"]==known,"persistent_peer")
            known = e["peer_conn"]
        if status=="timeout":
            need(e["attempted"] and end[2]>=limit and e["received"] is None, "false_timeout")
        need((status in ("ok","late"))==bool(e["received"]), "sample_reply")
        if e["received"]:
            need(e["sent"] and (status=="ok")== (e["received"][2]<=limit), "deadline")
        for peer in (req,ack,drop,late):
            if peer:
                need(peer["nonce"]==e["nonce"] and e["sent"] is not None, "unpaired")
        if req:
            need(req["peer_port"]==e["local_port"] and req["seq"]>rx_order and
                 req["peer_conn"] is not None, "server_socket")
            rx_order = req["seq"] if keep else 0
            ordered(stamp(req["received"]),req["instant"])
        need(not (ack and drop), "double_response")
        for peer in (ack,drop):
            if peer:
                need(req and req["seq"]<peer["seq"] and peer["peer_port"]==req["peer_port"] and
                     peer["peer_conn"]==req["peer_conn"], "server_reply")
        if ack:
            ordered(req["instant"],stamp(ack["sent"]),ack["instant"])
        if late:
            need(keep and ack and status=="timeout" and e["phase"]=="response" and e["seq"]<late["seq"]
                 and late["local_port"]==port and late["peer_conn"]==ack["peer_conn"], "late_reply")
            ordered(e["instant"],stamp(late["received"]),late["instant"])
        if e["received"]:
            need(ack and e["peer_conn"]==ack["peer_conn"], "unpaired_success")
        rows.append(e)
    return rows


def assess_flow(flow, rows, tables, times):
    rev0,rev1,patch0,patch1,undo0,undo1 = times
    client = roles(flow)[0]=="client"
    witness = flow.startswith("w")
    keep = flow.endswith("_keep")
    # Only use UTC to select descriptive cross-host windows. No latency
    # estimate or ordering of monotonic clocks belonging to different hosts.
    lo,hi = (0,2) if client else (1,1)
    main = rows[:MAIN]
    baseline = [r for r in main if r["end"][hi]<rev0[lo]]
    active = [r for r in main if patch1[hi]<r["start"][lo] and r["end"][hi]<undo0[lo]]
    recovery = [r for r in rows if r["start"][lo]>undo1[hi] and r["end"][hi]<=undo1[hi]+15*S]
    coverage = rows[-1]["start"][lo]>=undo1[hi]+15*S
    timeouts = [r for r in active if r["status"]=="timeout"]
    stable = group(timeouts, True)
    returned = group([r for r in recovery if r["status"]=="ok"])
    resumed = [r for r in recovery if r["status"]=="ok"]
    first_five = len(baseline)>=5 and all(r["status"]=="ok" for r in baseline[:5])
    gaps = [b["start"][2]-a["start"][2] for a,b in zip(rows,rows[1:])]
    jitter = sum(abs(r["lag_ns"])>SKEW for r in rows)
    # A broken persistent connection is not a long sequence of denied requests.
    lost = keep and any(not r["attempted"] or r["status"] in ("closed","refused","invalid","io_error")
                        or (r["phase"]=="connect" and r["status"]!="ok") for r in rows)
    aux = {k:sum(r["number"] in tables[k] for r in rows) for k in APPS[1:]+("response_timeout",)}
    ok = [r for r in rows if r["status"]=="ok"]
    after = [r for r in active if stable and r["tick"]>stable[-1]["tick"]]
    again = [r for r in after if r["status"] in ("ok","late")]
    delayed = [tables["late_response"][r["number"]] for r in active if r["number"] in tables["late_response"]]
    late_active = sum(stable[-1]["end"][2] < r["received"][0] and r["received"][hi] < undo0[lo]
                      for r in delayed) if stable else 0
    if returned:
        post_return_failures = sum(r["status"]!="ok" for r in recovery if r["tick"]>returned[-1]["tick"])
    else:
        post_return_failures = None
    reasons = []
    if jitter:
        reasons.append("launch_lag")
    if lost:
        reasons.append("persistent_lost")
    if not first_five:
        reasons.append("baseline")
    if not coverage:
        reasons.append("short_recovery")
    if not active:
        reasons.append("empty_policy_window")
    faults = []
    if witness:
        if len(ok)!=N:
            faults.append("witness_not_continuous")
    else:
        if not stable:
            faults.append("no_five_timeouts")
        if again or late_active:
            faults.append("response_after_timeout_group")
        if not returned:
            faults.append("no_five_recoveries")
        if post_return_failures:
            faults.append("recovery_not_continuous")
    result = dict(status="INCONCLUSIVE" if reasons else "FAIL" if faults else "PASS",
                  invalid=reasons, failures=faults, reference_ok=first_five,
                  policy_window_basis="collector_client_monotonic" if client else "utc_descriptive_unbounded",
                  launch_lag_over_50ms=jitter,
                  max_abs_lag_ns=max(abs(r["lag_ns"]) for r in rows),
                  gap_outside_200_300ms=sum(abs(g-STEP)>SKEW for g in gaps),
                  persistent_lost=lost, samples=counts(rows), primary=counts(main),
                  extra_followup=counts(rows[MAIN:]), before_revocation=counts(baseline),
                  strictly_inside_patch_window=counts(active), recovery_15s=counts(recovery),
                  recovery_coverage_15s=coverage, matched_successes=len(ok), paired=aux,
                  first_timeout_tick=timeouts[0]["tick"] if timeouts else None,
                  first_five_timeouts_ticks=[stable[0]["tick"],stable[-1]["tick"]] if stable else None,
                  five_timeouts_min_span_ns=stable[-1]["end"][0]-stable[0]["start"][2] if stable else None,
                  after_five_timeouts=counts(after),late_responses_during_after_five=late_active,
                  first_recovery_tick=resumed[0]["tick"] if resumed else None,
                  first_five_recoveries_ticks=[returned[0]["tick"],returned[-1]["tick"]] if returned else None,
                  failures_after_five_recoveries=post_return_failures,
                  paired_server_reads_for_timeouts=sum(r["number"] in tables["received"] for r in timeouts),
                  paired_server_writes_for_timeouts=sum(r["number"] in tables["responded"] for r in timeouts))
    # The five-sample span and inter-sample gaps use the source's local
    # monotonic clock only. The intervals below require the collector domain.
    if client:
        def elapsed(a,b,row,field):
            t = row[field]
            return [t[0]-b[2],t[2]-a[0]]
        result["latency_bounds_ns"] = dict(
            revocation_to_timeout_end=elapsed(rev0,rev1,timeouts[0],"end") if timeouts else None,
            revocation_to_group_start=elapsed(rev0,rev1,stable[0],"start") if stable else None,
            revocation_to_group_end=elapsed(rev0,rev1,stable[-1],"end") if stable else None,
            patch_to_group_start=elapsed(patch0,patch1,stable[0],"start") if stable else None,
            patch_to_group_end=elapsed(patch0,patch1,stable[-1],"end") if stable else None,
            restore_to_first_response=elapsed(undo0,undo1,resumed[0],"received") if resumed else None,
            restore_to_confirmed_response=elapsed(undo0,undo1,returned[-1],"received") if returned else None)
    else:
        result["latency_bounds_ns"] = None
    return result


def assess(events,origin_utc_ns,revoked,block,restore,ids):
    """JSON-serializable aggregate. Caller verifies Pod boot/time namespaces
    and policy continuity reads. PASS denotes observed service behaviour only.
    Any loss of evidence or broken persistent socket prevents qualification.
    """
    result = dict(schema="trg.aks.p2first.assess/1",scope="technical_tcp_service",
                  status="INCONCLUSIVE",reason="incomplete",causal="not_established",attributed=False,
                  cross_node="utc_descriptive_unbounded",expected_samples=8*N,primary_samples=8*MAIN,
                  extra_followup_samples=8*(N-MAIN),flows={},comparison_eligible=False)
    try:
        times = chronology(origin_utc_ns,revoked,block,restore,ids)
        plans,ends,tables,aux = index(events,origin_utc_ns,ids)
        result["samples"] = len(tables["sample"])
        result["server_errors"] = aux["server_error"]
        result["drain_errors"] = aux["drain_error"]
        result["api_bounds_ns"] = dict(revocation_to_patch_request=bounds(times[1],times[2]),
                                       block_request=bounds(times[2],times[3]),
                                       restore_request=bounds(times[4],times[5]),
                                       between_patch_requests=bounds(times[3],times[4]))
        observed = {r:{} for r in ROLES}
        for flow in FLOWS:
            rows = validate_flow(flow,plans,tables)
            observed[roles(flow)[0]][flow] = dict(Counter(r["status"] for r in rows))
            result["flows"][flow] = assess_flow(flow,rows,tables,times)
        for r in ROLES:
            need(observed[r]==ends[r]["counts"],"count_mismatch")
        flows = result["flows"]
        result["failed_flows"] = [f for f in FLOWS if flows[f]["failures"]]
        result["incomplete_flows"] = [f for f in FLOWS if flows[f]["invalid"]]
        result["witness_ok"] = all(flows[f]["samples"]["not_ok"]==0 for f in FLOWS if f.startswith("w"))
        result["all_samples"] = counts(list(tables["sample"].values()))
        if result["incomplete_flows"] or aux["drain_error"]:
            result["reason"] = "measurement_incomplete"
        elif result["failed_flows"]:
            result.update(status="FAIL", reason="service_criteria",comparison_eligible=result["witness_ok"])
        else:
            result.update(status="PASS", reason="observed_service_only",comparison_eligible=True)
    except Invalid as exc:
        result["reason"] = str(exc)
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,OverflowError):
        result["reason"] = "malformed"
    return result
