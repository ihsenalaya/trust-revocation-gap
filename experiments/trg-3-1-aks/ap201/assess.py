# SPDX-License-Identifier: Apache-2.0
"""A-t0. Chronologie de service uniquement, sans attribution réseau."""
from collections import Counter
from hashlib import sha256
import re

S = 1_000_000_000
STEP = 250_000_000
TIMEOUT = 180_000_000
SKEW = 50_000_000  # tolérance de lancement, pas une borne inter-hôtes
N, MAIN, RESET = 400, 320, 4*S
EPS = 5_000_000  # Hypothèse relative inter-domaines vérifiée séparément.
IMAGE = "mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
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


def ordered(*stamps):
    need(all(a[2] <= b[0] and a[1] <= b[1] for a,b in zip(stamps,stamps[1:])), "clock_order")


def roles(flow):
    other = "witness" if flow.startswith("w") else "target"
    return ("client",other) if "in_" in flow else (other,"client")


def outgoing(role):
    return [f for f in FLOWS if roles(f)[0]==role]


def counts(rows):
    observed = Counter(x["status"] for x in rows)
    return dict(n=len(rows),attempted=sum(x["attempted"] for x in rows),
                not_ok=len(rows)-observed["ok"],by_status={s:observed[s] for s in STATUS})


def index(events, origin, ids):
    streams = {r:[] for r in ROLES}
    for e in events:
        need(e["schema"]=="trg.aks.ap201.tcp/1" and e["role"] in ROLES and uint(e["seq"],1),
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
             close["instant"][0]>=plan["origin_ns"]+N*STEP+RESET+500_000_000, "stream_incomplete")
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
                 and e["conn"]==((rank+(MAIN*8 if e["tick"]>=MAIN else 0)) if keep else number) and hexid(e["nonce"],32)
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
    linked = False
    for tick in range(N):
        number = tick*8+rank
        e, req, ack, late, drop = (tables[k].get(number) for k in (*APPS,"response_timeout"))
        if tick==MAIN:
            last, port, known, broken, rx_order = None,None,None,False,0
        fresh = tick==0 or not keep or (tick>=MAIN and not linked)
        start,end = stamp(e["start"]),stamp(e["end"])
        due = plans[src]["origin_ns"]+tick*STEP+(RESET if tick>=MAIN else 0)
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
            if keep:
                if tick>=MAIN and e["connected"]:
                    linked = True
                if tick<MAIN or linked:
                    if status not in ("ok","timeout","late") or e["phase"]=="connect":
                        broken = True
        else:
            need(not stamps and ((broken and status=="closed" and e["phase"]=="persistent_lost") or
                 (status=="skipped" and e["phase"]=="schedule" and e["lag_ns"]>=STEP)), "false_attempt")
        if e["local_port"] is not None:
            need(uint(e["local_port"],1) and e["local_port"]<=65535, "port")
        need(not e["sent"] or e["local_port"] is not None, "port")
        if keep:
            if fresh:
                port = e["local_port"]
            need(e["local_port"]==port, "persistent_port")
            if known is not None:
                need(e["peer_conn"]==known,"persistent_peer")
            known = e["peer_conn"]
        if status=="timeout":
            need(e["attempted"] and end[2]>=limit-EPS and e["received"] is None, "false_timeout")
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


def fingerprint(s):
    return sha256(s.encode("utf-8")).hexdigest()


def identities(aux):
    pre = {}
    for entry in aux:
        if entry["control"]=="pre":
            role = entry["role"]
            need(role in (*ROLES,"collector") and role not in pre, "identity_duplicate")
            obj = entry["identity"]
            need(all(hexid(obj[k]) for k in ("uid","boot","time_ns")), "identity")
            pre[role] = obj
    need(len(pre)==4 and len({x["uid"] for x in pre.values()})==4, "identity_missing")
    need(all(pre["client"][k]==pre["collector"][k] for k in ("boot","time_ns")) and
         pre["target"]["boot"]==pre["witness"]["boot"]!=pre["client"]["boot"], "domains")
    return {role:pre[role]["uid"] for role in ROLES}


def chronology(marks, ids):
    trace = sorted((m["item"] for m in marks if m["label"]=="transition"),key=lambda e:e["generation"])
    need([e["state"] for e in trace]==["TRUSTED","REVOKED","TRUSTED"], "transitions")
    clocks = []
    for i, t in enumerate(trace,1):
        need(t["event"]=="trg31_decision" and t["backend"]=="A" and t["image"]==IMAGE and
             t["generation"]==i and t["workloadUID"] and t["assessmentUID"] and t["assessmentRV"] and
             all(t[k]==trace[0][k] for k in ("assessmentUID","workloadUID")), "trace_identity")
        clocks.append(stamp([t["mono_before_ns"],t["utc_ns"],t["mono_after_ns"]]))
    initial, t0, trusted = clocks
    ordered(initial,t0,trusted)
    seen = sorted((m["item"] for m in marks if m["label"]=="snapshot"),key=lambda x:x["ended"][0])
    states, steps = [], []
    for x in seen:
        end = stamp(x["ended"])
        need(x["ok"] is True and type(x["policy"]) is bool and type(x["label"]) is bool and
             x["uid_sha256"]==fingerprint(trace[0]["assessmentUID"]) and
             x["workload_uid_sha256"]==fingerprint(trace[0]["workloadUID"]) and
             x["pod_uid_sha256"]==ids["target"] and
             all(x["pods"][r]["uid_sha256"]==ids[r] for r in ROLES), "snapshot_binding")
        if x["state"]=="Unknown" and not states:
            continue
        need(x["state"] in ("TRUSTED","REVOKED") and x["observed_generation"]==x["generation"]
             and x["action"]==("quarantine" if x["state"]=="REVOKED" else ""), "snapshot_state")
        if not states or states[-1]!=x["state"]:
            states.append(x["state"])
            steps.append(x)
    need(states==["TRUSTED","REVOKED","TRUSTED"],"status_history")
    pre, locked, restored = steps
    ordered(initial,pre["ended"],t0,locked["ended"],trusted,restored["ended"])
    need(not pre["policy"] and not pre["label"], "already_quarantined")
    return t0,trusted,restored["ended"],dict(
        snapshots=len(seen), revoked_read_ns=relative(locked["ended"],t0,True),
        reauthorization_ns=relative(trusted,t0,True), first_trusted_read_ns=relative(restored["ended"],t0,True),
        revoked_rule=locked["policy"], revoked_label=locked["label"],
        trusted_rule=restored["policy"], trusted_label=restored["label"],
        final_rule=seen[-1]["policy"],final_label=seen[-1]["label"])


def relative(t, reference, local):
    if t is None:
        return None
    if local:
        return [t[0]-reference[2],t[2]-reference[0]]
    return [t[1]-reference[1]-EPS,t[1]-reference[1]+EPS]


def one_second(interval):
    if not interval:
        return "FAIL"
    return "PASS" if interval[1]<=S else "FAIL" if interval[0]>S else "INCONCLUSIVE"


def five(rows, predicate, duration=True):
    run = []
    for x in rows:
        if not predicate(x):
            run = []
            continue
        if run and x["tick"]!=run[-1]["tick"]+1:
            run = []
        run.append(x)
        if len(run)>=5 and (not duration or x["end"][0]-run[0]["start"][2]>=S):
            return run
    return []


def recovery(post, anchor, local):
    # The 4 s break consumes part of the 15 s deadline. Neither the old
    # socket nor a synthetic origin at tick 320 can count as a recovery.
    def delay(x, field):
        return relative(x[field], anchor, local)
    need(post[0]["fresh"] and post[0]["tick"]==MAIN,"reset_missing")
    inside = [x for x in post if delay(x,"start")[0]>0 and delay(x,"end")[1]<=15*S]
    possible = [x for x in post if delay(x,"start")[1]>0 and delay(x,"end")[0]<=15*S]
    good = lambda x:x["attempted"] and x["status"]=="ok"
    returned = five(inside,good,False)
    maybe = five(possible,good,False)
    later = [x for x in inside if returned and x["tick"]>returned[-1]["tick"] and not good(x)]
    boundary = [x for x in possible if x not in inside]
    valid = (delay(post[0],"start")[0]>0 and delay(post[0],"end")[1]<15*S and
             delay(post[-1],"start")[0]>=15*S)
    if not valid or (not returned and maybe):
        status = "INCONCLUSIVE"
    elif not returned or later:
        status = "FAIL"
    elif any(x["tick"]>returned[-1]["tick"] and not good(x) for x in boundary):
        status = "INCONCLUSIVE"
    else:
        status = "PASS"
    first = next((x for x in inside if good(x)),None)
    return dict(status=status, covered=valid, window=counts(inside), boundary=len(boundary),
                first_probe_ns=delay(post[0],"start"),
                first_success_ns=delay(first,"received") if first else None,
                confirmed_ns=delay(returned[-1],"end") if returned else None,
                ticks=[returned[0]["tick"],returned[-1]["tick"]] if returned else None,
                fresh_attempts=sum(x["attempted"] and x["fresh"] for x in inside),
                connections=sum(x["connected"] is not None for x in inside),
                failures_after_five=len(later))


def analyse_flow(flow, rows, tables, t0, trusted, restored):
    main, post = rows[:MAIN],rows[MAIN:]
    local = roles(flow)[0]=="client"
    persistent = flow.endswith("_keep")
    witness = flow.startswith("w")
    def rel(x):
        return relative(x,t0,local)
    before = [x for x in main if rel(x["end"])[1]<0]
    active = [x for x in main if rel(x["start"])[0]>0 and relative(x["end"],trusted,local)[1]<0]
    need(len(before)>=5 and len(active)>0,"window_empty")
    def blocked(x):
        if not x["attempted"] or x["received"] or any(
                x["number"] in tables[k] for k in ("received","responded","late_response")):
            return False
        if persistent:
            return x["phase"]=="response" and bool(x["sent"]) and x["status"]=="timeout"
        return x["phase"]=="connect" and x["status"] in ("timeout","refused")
    def timeout(x):
        return x["attempted"] and x["status"]=="timeout"
    def valid_reply(x):
        return x["received"] or tables["late_response"].get(x["number"],{}).get("received")
    stable = five(active,blocked)
    expired = five(active,timeout)
    first = next((x for x in active if blocked(x)),None)
    explicit = next((x for x in active if x["status"]=="refused"),None)
    tail = [x for x in active if stable and x["tick"]>stable[-1]["tick"]]
    replies = [x for x in main if valid_reply(x)]
    last = max((valid_reply(x) for x in replies if rel(valid_reply(x))[0]>0),
               key=lambda v:v[2], default=None)
    sent = [x for x in main if x["sent"]]
    previous = [x for x in replies if rel(x["sent"])[1]<0 and rel(valid_reply(x))[0]>0]
    late = [x for x in main if x["number"] in tables["late_response"]]
    baseline = all(x["status"]=="ok" for x in before)
    coverage = (rel(active[-1]["end"])[0]>=60*S)
    scores = recovery(post,restored,local)
    start = rel(stable[0]["start"]) if stable else None
    confirm = rel(stable[-1]["end"]) if stable else None
    invalid, failures = [], []
    if not baseline:
        invalid.append("baseline_loss")
    if not coverage:
        invalid.append("short_observation")
    timing = [x for x in rows if abs(x["lag_ns"])>SKEW or x["elapsed_ns"]>TIMEOUT+SKEW]
    if timing:
        invalid.append("timing")
    if any(x["status"] in ("skipped","invalid","io_error") for x in rows):
        invalid.append("invalid_exchange")
    if persistent and any(x["phase"]=="persistent_lost" or x["status"]=="closed" for x in main):
        invalid.append("socket_lost")
    if witness:
        if any(x["status"]!="ok" for x in rows):
            invalid.append("witness_loss")
    else:
        if not stable:
            failures.append("no_stable_block")
        elif any(not blocked(x) for x in tail):
            failures.append("not_continuous")
        if start:
            if one_second(start)=="FAIL":
                failures.append("start_over_1s")
            if one_second(start)=="INCONCLUSIVE":
                invalid.append("start_boundary")
        if scores["status"]=="FAIL":
            failures.append("recovery_failed")
        if scores["status"]=="INCONCLUSIVE":
            invalid.append("recovery_uncertain")
    return dict(status="INCONCLUSIVE" if invalid else "FAIL" if failures else "PASS",
                invalid=invalid, failures=failures, clock="monotonic" if local else "utc_relative_bound",
                primary=counts(main), followup=counts(post), baseline=counts(before), after_t0=counts(active),
                samples_outside_windows=MAIN-len(before)-len(active), timing_anomalies=len(timing),
                last_covered_ns=rel(active[-1]["end"]),
                first_refused_ns=rel(explicit["end"]) if explicit else None,
                t3_ns=rel(first["end"]) if first else None, t4_start_ns=start,t4_confirm_ns=confirm,
                t4_ticks=[stable[0]["tick"],stable[-1]["tick"]] if stable else None,
                t4_start_1s=one_second(start),t4_confirm_1s=one_second(confirm),
                first_five_timeouts_ticks=[expired[0]["tick"],expired[-1]["tick"]] if expired else None,
                first_five_timeouts_end_ns=rel(expired[-1]["end"]) if expired else None,
                after_t4=counts(tail),exceptions_after_t4=sum(not blocked(x) for x in tail),
                primary_sent=len(sent), primary_server_received=sum(x["number"] in tables["received"] for x in main),
                primary_paired_replies=len(replies), primary_late_response=len(late),
                sent_at_t0_boundary=sum(rel(x["sent"])[0]<=0<=rel(x["sent"])[1] for x in sent),
                in_flight_replies_after_t0=len(previous),
                received_for_timeout=sum(timeout(x) and x["number"] in tables["received"] for x in active),
                replies_for_timeout=sum(timeout(x) and bool(valid_reply(x)) for x in active),
                connected_after_t0=sum(x["connected"] is not None for x in active),
                last_response_after_t0_ns=rel(last), recovery=scores)



def assess(events, marks, aux):
    """Le collecteur contrôle séparément la calibration et sa continuité."""
    result = dict(schema="trg.aks.ap201.assess/1", scope="technical_tcp_service", backend="A",
                  status="INCONCLUSIVE", reason="incomplete", security="INCONCLUSIVE",
                  causal="not_established", attributed=False, t1_ns=None, t2_ns=None,
                  relative_utc_bound_ns=EPS, flows={}, expected_samples=N*8,
                  primary_samples=MAIN*8, followup_samples=(N-MAIN)*8)
    try:
        data = [e for e in events if e.get("calibration",False) is not True]
        result["excluded_calibration_samples"] = sum(
            e.get("calibration") is True and e["event"]=="sample" for e in events)
        ids = identities(aux)
        t0,trusted,restored,result["observations"] = chronology(marks,ids)
        origins = [e["start_ns"] for e in data if e["event"]=="planned"]
        need(len(origins)==3 and uint(origins[0],1),"missing_plan")
        plans,ends,tables,errors = index(data,origins[0],ids)
        result["t0_utc_ns"] = t0[1]
        result["t0_width_ns"] = t0[2]-t0[0]
        observed = {r:{} for r in ROLES}
        flows = result["flows"]
        for f in FLOWS:
            rows = validate_flow(f,plans,tables)
            observed[roles(f)[0]][f] = dict(Counter(x["status"] for x in rows))
            flows[f] = analyse_flow(f,rows,tables,t0,trusted,restored)
        for r in ROLES:
            need(observed[r]==ends[r]["counts"],"count_mismatch")
        result["server_errors"] = errors["server_error"]
        result["drain_errors"] = errors["drain_error"]
        targets = [flows[k] for k in FLOWS[:4]]
        result["witness_ok"] = all(flows[k]["primary"]["not_ok"]==flows[k]["followup"]["not_ok"]==0
                                   for k in FLOWS[4:])
        result["failed_flows"] = [f for f in FLOWS if flows[f]["failures"]]
        result["invalid_flows"] = [f for f in FLOWS if flows[f]["invalid"]]
        result["recovery_failures"] = [f for f in FLOWS[:4] if flows[f]["recovery"]["status"]=="FAIL"]
        first = [x["t3_ns"] for x in targets if x["t3_ns"]]
        result["t3_ns"] = [min(a[i] for a in first) for i in (0,1)] if first else None
        for key in ("t4_start_ns","t4_confirm_ns"):
            result[key] = ([max(x[key][i] for x in targets) for i in (0,1)]
                           if all(x[key] for x in targets) else None)
        result["t4_start_1s"] = one_second(result["t4_start_ns"])
        result["t4_confirm_1s"] = one_second(result["t4_confirm_ns"])
        if any(set(x["invalid"])-{"start_boundary"} for x in flows.values()):
            result["reason"] = "measurement_incomplete"
        elif result["recovery_failures"]:
            result.update(status="FAIL",reason="recovery_failed")
        elif result["failed_flows"]:
            result.update(status="FAIL",reason="service_criteria")
        elif result["invalid_flows"] or errors:
            result["reason"] = "measurement_uncertain"
        else:
            result.update(status="PASS",reason="observed_service_only")
    except Invalid as exc:
        result["reason"] = str(exc)
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,OverflowError):
        result["reason"] = "malformed"
    return result
