"""Private, read-only paired replay. All exported rows are numeric or plan aliases."""
import collections
import csv
import io
from pathlib import Path
import sys
import types

sys.path.insert(0,str(Path(__file__).resolve().parent))
import adapter
import readiness
from plan import TARGET_NS, PEER_NS, S, EPS, source, decode, pack, sha, plan, positions, require

# Reuse only the pinned, side-effect-free journal and TCP readers. The kind
# deployment paths, Docker process reader and single host assumption do not apply.
def readers():
    h=types.ModuleType("probe31")
    exec(compile(source("evidence.py"),"evidence31","exec"),h.__dict__)
    text=source("verify.py")
    for start,end in (("def uint(","def decision("),("def first_stable(","def last(")):
        exec(compile(text[text.index(start):text.index(end)],"trace31","exec"),h.__dict__)
    h.collections=collections
    return h

V=readers()


def clock_proof(proof,start):
    # For each of the two domains: prequalification plus the entire 80 s.
    readings=proof["samples"]
    require(len(readings)>=801 and readings[480]["utc"]<=start and
            start-readings[480]["utc"]<=S and readings[-1]["utc"]>=start+80*S,"clock_coverage")
    clock=V.Clock()
    for i,t in enumerate(readings):
        clock.add(t)
        if i:
            span=V.mono(t)-V.mono(readings[i-1])
            require(200_000_000<=span<=300_000_000 and readings[i-1]["utc"]<t["utc"],"clock_gap")
    require(V.mono(readings[480])-V.mono(readings[0])>=120*S-50_000_000,"preflight")
    clock.check()
    return clock


def check_sync(exchanges,start,clocks):
    # Twelve exchanges before and after, reference node 0. No row selection.
    require(len(exchanges)==24,"offset_count")
    previous=0
    for i,(before,remote,after) in enumerate(exchanges):
        a,b,c=clocks[0].add(before),clocks[1].add(remote),clocks[0].add(after)
        require(previous<=a<=c and -EPS<=b-c<=b-a<=EPS and before["hi"]<=after["lo"],"offset")
        require((start-10*S<=a<=c<=start if i<12 else start+80*S<=a<=c<=start+90*S),"offset_period")
        previous=c
    for obj in clocks:obj.check()


def runtime(observations,members,start):
    # Outside the target's data path. Collect GET/status every half second.
    require(len(observations)==161,"runtime_count")
    for i,record in enumerate(observations):
        require(record["seq"]==i and set(record["pods"])==set(V.ROLES),"runtime_seq")
        for role,s in record["pods"].items():
            m=members[role]
            require(s["code"]==200 and s["rv"] and s["ready"] is True and s["running"] is True and
                    s["deleting"] is False and s["restart_count"]==0 and
                    all(s[k]==m[k] for k in ("uid","node","container","image_id","ip")) and
                    abs(s["before_ns"]-start-i*S//2)<=100_000_000 and
                    0<=s["after_ns"]-s["before_ns"]<=500_000_000,"runtime_gap")


def tcp(get,phase,part,pos,root,cfg):
    p=V.plan_ok(part["plan"])
    start=p["start_ns"]
    require(p["run"]==pos["id"]+"-"+phase and p["duration_s"]==80 and
            p["namespace"]==TARGET_NS and p["image"]==cfg["Image"] and p["backend"]==cfg["Backend"],"plan")
    clocks=[clock_proof(proof,start) for proof in part["clocks"]]
    require(len(clocks)==2 and len({c["boot"] for c in part["clocks"]})==2,"domains")
    logs={}
    directory={}
    for role,peer in p["peers"].items():
        worker=pos[role+"_node"]
        require(root["nodes"][worker]==peer["node"],"placement")
        log=V.journal(get(phase+"-"+role+".jsonl"),p,role,clocks[worker])
        require(log[0]["data"]["boot"]==part["clocks"][worker]["boot"],"restarted")
        logs[role]=log
        for line in log:
            for field in ("after","begin","when"):
                item=line["data"].get(field)
                if item is not None:directory[id(item)]=worker
    router=types.SimpleNamespace(add=lambda t:clocks[directory[id(t)]].add(t))
    records=V.probe_trace(p,logs,router)
    check_sync(part["exchanges"],start,clocks)
    require(len(records)==2560,"cardinality")
    participant=part["members"]
    require(set(participant)==set(V.ROLES),"members")
    for role,r in participant.items():
        peer=p["peers"][role]
        require(r["uid"]==peer["uid"] and r["name"]==peer["name"] and r["node"]==peer["node"] and r["ip"]==peer["ip"] and
                r["namespace"]==(TARGET_NS if role=="target" else PEER_NS) and
                r["image"]==cfg["Image"] and r["image_id"].endswith("@"+cfg["Image"].split("@")[1]) and
                adapter.HEX.fullmatch(r["container"]) and r["restart_count"]==0 and
                r["ready_ns"]<=start and r["alive_until_ns"]>=start+80*S,"runtime")
    require(len({x["container"] for x in participant.values()})==3,"container_reuse")
    runtime(part["observations"],participant,start)
    return records


def cost_scope(scope,arm,backend,inventory):
    """Match the process roster to both Enforcers and all serving controllers."""
    units=collections.defaultdict(set)
    require(scope and all(adapter.HEX.fullmatch(k) for k in scope),"cost_scope")
    for x in scope.values():
        u=x["unit"]
        require(adapter.HEX.fullmatch(x["container_sha256"]) and
                x["kind"]==("adapter" if u=="adapter" else "engine"),"cost_unit")
        units[u].add(x["container_sha256"])
    require(sum(len(x) for x in units.values())==len(set.union(*units.values())),"cost_overlap")
    if arm=="NeuVector":
        require(set(units)=={"decision","controller","enforcer","adapter"} and
                sum(x["unit"]=="adapter" for x in scope.values())==1,"cost_scope_nv")
        for label,objects in zip(("enforcer","controller"),inventory[2:]):
            require(units[label]=={sha(x[1].encode()) for x in objects.values()},"cost_unobserved")
    else:
        require(set(units)==({"decision","agent"} if backend=="C" else {"decision"}),"cost_scope_trg")


def costs(samples,start,arm,scope=None):
    # Raw per-process cumulative CPU (ns), resident bytes. No subtraction
    # of the adapter from an overlapping cgroup or namespace total.
    wanted={"engine","adapter"} if arm=="NeuVector" else {"engine"}
    require(len(samples)==81,"cost_samples")
    members={}
    totals=[]
    for i,row in enumerate(samples):
        require(row["seq"]==i and abs(row["utc_ns"]-start-i*S)<=100_000_000,"cost_time")
        entries=row["processes"]
        by_id={x["process_sha256"]:x for x in entries}
        require(len(entries)==len(by_id) and {x["kind"] for x in entries}==wanted,"cost_identity")
        require(i==0 or set(members)==set(by_id),"process_restart")
        if scope is not None:
            require(set(scope)==set(by_id) and all(by_id[k]["kind"]==v["kind"] for k,v in scope.items()),
                    "missing_process")
        for identity,x in by_id.items():
            require(adapter.HEX.fullmatch(identity) and V.uint(x["cpu_ns"]) and V.uint(x["rss_bytes"]) and
                    x["rss_bytes"]>0 and (i==0 or (members[identity]["kind"]==x["kind"] and
                    members[identity]["cpu_ns"]<=x["cpu_ns"])),"cost_reset")
        members=by_id
        totals.append({k:tuple(sum(x[n] for x in entries if x["kind"]==k) for n in ("cpu_ns","rss_bytes"))
                       for k in sorted(wanted)})
    result={}
    for k in ("engine","adapter"):
        result[k+"_cpu_ns"]=totals[-1][k][0]-totals[0][k][0] if k in wanted else None
        result[k+"_peak_rss_bytes"]=max(x[k][1] for x in totals) if k in wanted else None
    result.update(total_cpu_ns=sum(totals[-1][k][0]-totals[0][k][0] for k in wanted),
                  peak_sum_rss_bytes=max(sum(v[1] for v in sample.values()) for sample in totals))
    return result


def numeric_bounds(x):
    return [max(0,x-EPS),x+EPS]


def target_groups(trace):
    data=collections.defaultdict(list)
    for x in trace:
        if "target" in (x["src"],x["dst"]):data[x["src"],x["dst"],x["mode"]].append(x)
    require(len(data)==4 and all(len(xs)==320 for xs in data.values()),"streams")
    return data


def exposure(rows,at):
    post=[x for x in rows if (x["sent_ns"] or 0)>at+EPS]
    success=[x for x in post if x["reply_ns"] is not None]
    return dict(sent=len(post),responses=len(success),on_time=sum(x["outcome"]=="ok" for x in success),
                last_success_sent_ns=max((x["sent_ns"]-at for x in success),default=None),
                last_reply_ns=max((x["reply_ns"]-at for x in rows if (x["reply_ns"] or 0)>at+EPS),default=None),
                uncertain_send=sum(x["sent_ns"] is not None and abs(x["sent_ns"]-at)<=EPS for x in rows),
                connected_after=sum((x["connect_ns"] or 0)>at+EPS and x["connected_ns"] is not None for x in rows))


def main_service(rows,t0):
    metrics={}
    intervals=[]
    restarted=False
    violation=False
    for (a,b,mode),xs in target_groups(rows).items():
        baseline=[x for x in xs if x["attempt_ns"]<t0-EPS and x["result_ns"]<t0-EPS]
        require(len(baseline)>=5 and all(x["outcome"]=="ok" for x in baseline),"baseline")
        post=[x for x in xs if x["attempt_ns"]>t0+EPS]
        require(post and xs[-1]["result_ns"]>=t0+60*S,"short_follow")
        k=("in" if b=="target" else "out")+"_"+mode+"_"
        d=exposure(xs,t0)
        stable=V.first_stable(post)
        d["first_loss_ns"]=next((x["result_ns"]-t0 for x in post if V.blocked(x)),None)
        d["first_explicit_ns"]=next((x["result_ns"]-t0 for x in post if x["outcome"] in ("prohibited","refused")),None)
        d["closed_slots"]=sum(x["outcome"]=="closed" for x in post)
        d["stable_start_ns"]=d["confirmation_ns"]=None
        if stable:
            d["stable_start_ns"]=stable["start_ns"]-t0
            d["confirmation_ns"]=stable["confirmed_ns"]-t0
            intervals.append(stable)
            restarted |= any(not V.blocked(x) for x in post if x["seq"]>stable["end_seq"])
        violation |= any((x["sent_ns"] or 0)>t0+S+EPS and x["received_ns"] is not None or
                         (x["connect_ns"] or 0)>t0+S+EPS and x["connected_ns"] is not None for x in post)
        metrics.update({k+key:value for key,value in d.items()})
    start=confirm=None
    if len(intervals)==4 and not restarted:
        start=max(x["start_ns"] for x in intervals)-t0
        confirm=max(x["confirmed_ns"] for x in intervals)-t0
        if confirm-start<S:start=confirm=None
    verdict="inconclusive"
    if violation or (start is not None and start-EPS>S):verdict="failed"
    elif start is not None and start+EPS<=S:verdict="observed"
    metrics.update(service=verdict,effective_start_ns=start,confirmation_ns=confirm,
                   start_lower_ns=None if start is None else numeric_bounds(start)[0],
                   start_upper_ns=None if start is None else numeric_bounds(start)[1],
                   confirmation_within_1s=None if confirm is None or abs(confirm-S)<=EPS else confirm+EPS<S,
                   interruption_lost=restarted)
    return metrics


def recreated(rows,restore):
    reached=lost=False
    recoveries=[]
    evidence={}
    for (a,b,mode),xs in target_groups(rows).items():
        key=("in" if b=="target" else "out")+"_"+mode+"_"
        before=[x for x in xs if x["result_ns"]<restore-EPS]
        require(len(before)>=230,"replacement_follow")
        reached |= any(x["received_ns"] or x["connected_ns"] for x in before)
        evidence[key+"replacement_replies"]=sum(x["reply_ns"] is not None for x in before)
        if mode=="persistent":
            # A persistent connection that never opened has no later traffic.
            # Only the initial connection attempt supplies an independent test.
            lost |= not V.blocked(dict(before[0],mode="new"))
            continue
        lost |= any(not V.blocked(x) for x in before)
        after=[x for x in xs if x["attempt_ns"]>restore+EPS]
        require(after and after[-1]["result_ns"]>=restore+15*S,"recovery_follow")
        for i in range(len(after)-4):
            if all(x["outcome"]=="ok" for x in after[i:i+5]):
                recoveries.append(after[i+4]["result_ns"]-restore)
                break
    recovery=max(recoveries) if len(recoveries)==2 else None
    return dict(evidence,recreated="failed" if reached else "inconclusive" if lost else "observed",
                recovery_ns=recovery,recovery_15s=None if recovery is None or abs(recovery-15*S)<=EPS else recovery<15*S,
                recovery_censored=recovery is None)



def verify_bridge(raw,members,events,*,http=False):
    actions=("withdraw","restore") if http else adapter.ACTIONS
    require(len(members)==len(events)==len(actions),"bridge_length")
    logs=list(V.rows(raw))
    result={}
    previous=0
    sandboxes=[]
    agents=set()
    for action,member,signal in zip(actions,members,events):
        pairs=[]
        answers=[]
        prev_action=previous
        clock=V.Clock()
        while logs and logs[0]["kind"]=="intent":
            call,answer=logs[:2]
            logs=logs[2:]
            require(call["action"]==answer["action"]==action and answer["kind"]=="response" and
                    call["operation"]==answer["operation"] and call["endpoint"]==answer["endpoint"] and
                    call["at"]==answer["start"] and answer["code"]==200,"controller_request")
            require(previous<=call["at"]["lo"]<=call["at"]["hi"]<=answer["end"]["lo"]<=answer["end"]["hi"]
                    and answer["end"]["utc"]>=call["at"]["utc"],"controller_time")
            clock.add(call["at"])
            clock.add(answer["end"])
            previous=answer["end"]["hi"]
            pairs.append(call)
            answers.append(answer["projection"])
        end=logs.pop(0)
        require(end["kind"]=="observed" and end["action"]==action and end["calls"]==len(pairs)
                and end["pod_sha256"]==sha(member["uid"].encode()) and
                end["app_sha256"]==sha(member["container"].encode()) and
                adapter.HEX.fullmatch(end["sandbox_sha256"]) and end["sandbox_sha256"]!=end["app_sha256"] and
                end["generation"]==signal["generation"] and end["quarantine"] is (action!="restore") and
                end["state"] in (("quarantined",) if action!="restore" else ("protect","monitor","discover")),
                "controller_observation")
        require(7<=len(pairs)<=28 and (len(pairs)-1)%3==0 and
                signal["utc_ns"]-EPS<=end["start"]["utc"]<=pairs[0]["at"]["utc"]<=pairs[-1]["at"]["utc"]<=end["end"]["utc"] and
                previous<=end["end"]["lo"] and V.uint(end["adapter_cpu_ns"]),"controller_sequence")
        clock.add(end["start"])
        clock.add(end["end"])
        clock.check()
        require(prev_action<=end["start"]["lo"]<=end["start"]["hi"]<=pairs[0]["at"]["lo"],"action_order")
        previous=end["end"]["hi"]
        before=[("read",end["app_sha256"]),("read",end["sandbox_sha256"]),("config",end["sandbox_sha256"])]
        patch=[("restore" if action=="restore" else "withdraw",end["sandbox_sha256"])]
        require([(v["operation"],v["endpoint"]) for v in pairs]==before+patch+before*((len(pairs)-4)//3),
                "controller_calls")
        require(answers[3] is None,"patch")
        for j in [0,*range(4,len(answers),3)]:
            child,parent,request=answers[j:j+3]
            require(child["endpoint"]==end["app_sha256"] and
                    child["parent"]==parent["endpoint"]==end["sandbox_sha256"] and parent["parent"] is None
                    and child["name"]==parent["name"]==sha(member["name"].encode()) and
                    parent["capable"] is True and parent["scoped"] is True and child["scoped"] is True and
                    child["node"]==parent["node"]==sha(member["node"].encode()) and
                    child["state"] not in ("exit","unmanaged") and
                    parent["state"] in ("protect","monitor","discover","quarantined") and
                    type(request["quarantine"]) is bool and (not request["quarantine"] or request["user"] is True),
                    "api_projection")
            for key in ("host","enforcer"):
                require(adapter.HEX.fullmatch(child[key]) and child[key]==parent[key]==answers[0][key],"agent")
            if j in (0,len(answers)-3):
                expected=(action=="restore") if j==0 else (action!="restore")
                require(request["quarantine"] is expected and (parent["state"]=="quarantined")==expected and
                        (j==0 or end["state"]==parent["state"]),"transition")
        sandboxes.append(end["sandbox_sha256"])
        agents.add((answers[0]["host"],answers[0]["enforcer"]))
        result.update({action+"_adapter_calls":len(pairs),
                       action+"_adapter_dispatch_ns":pairs[3]["at"]["utc"]-end["start"]["utc"],
                       action+"_event_to_patch_ns":pairs[3]["at"]["utc"]-signal["utc_ns"],
                       action+"_event_to_observed_ns":end["end"]["utc"]-signal["utc_ns"],
                       action+"_adapter_ns":V.mono(end["end"])-V.mono(end["start"]),
                       action+"_adapter_call_cpu_ns":end["adapter_cpu_ns"]})
    same=(sandboxes[0]==sandboxes[1] if http else sandboxes[0]!=sandboxes[1]==sandboxes[2])
    require(not logs and len(agents)==1 and same,"controller_close")
    return result


def signals(proof,control):
    cfg=proof["config"]
    require(cfg["ClusterUID"]==control["cluster_uid"] and cfg["Image"]==control["image"]
            and cfg["NamespaceUID"]==control["namespace_uid"] and cfg["PublicKeyB64"]==control["decision_key"]
            and cfg["SourceKeyB64"]==control["source_key"] and cfg["Backend"]==control["backend"],"trust_root")
    decisions=[]
    events=proof["events"]
    require(len(events)==3,"decisions")
    for action,event in zip(adapter.ACTIONS,events):
        require(action==event["action"] and V.uint(event["utc_ns"]) and
                0<=event["mono_after_ns"]-event["mono_before_ns"]<=EPS,"decision_clock")
        when=event["utc_ns"]
        d=adapter.verify_record(cfg,event["proof"],action,when)
        bound=d["Binding"]
        require(event["event"]=="trg31_decision" and event["generation"]==d["Generation"] and
                event["assessmentRV"] and event["state"]==d["State"] and event["backend"]==cfg["Backend"] and
                event["workloadUID"]==bound["WorkloadUID"] and event["assessmentUID"]==bound["AssessmentUID"] and
                event["image"]==cfg["Image"] and adapter.nanos(d["Decided"])<=when,"event")
        decisions.append(d)
    old,new,release=decisions
    require(old["Binding"]==new["Binding"]==release["Binding"] and
            old["Generation"]<=new["Generation"]<release["Generation"] and
            old["Digest"]==new["Digest"] and old["Version"]==new["Version"]<release["Version"] and
            adapter.nanos(new["Issued"])<adapter.nanos(release["Issued"]),"lineage")
    return events


def controller_trace(raw,evidence,actions):
    """Controller stdout filtered only by event name since the fresh bootstrap."""
    cfg=evidence["config"]
    scope=adapter.scope_hash(cfg)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    key=Ed25519PublicKey.from_public_bytes(adapter.b64(cfg["PublicKeyB64"]))
    begin=evidence["main"]["plan"]["start_ns"]
    last=evidence["replacement"]["plan"]["start_ns"]+80*S
    withdrawal,_,restore=actions
    header=decode(withdrawal["proof"]["record"])["Binding"]
    clock=V.Clock()
    rows=list(V.rows(raw))
    require(len(rows)>=6 and len(rows)%2==0 and rows[-2]["generation"]>=restore["generation"],"trace_length")
    oldrv=None
    seen=set()
    prev=0
    authorized=False
    through=0
    for i,(signal,commit) in enumerate(zip(rows[::2],rows[1::2]),1):
        data=commit["data"]
        when=clock.add(dict(lo=signal["mono_before_ns"],utc=signal["utc_ns"],hi=signal["mono_after_ns"]))
        pre,post=(dict(lo=lo,utc=utc,hi=hi) for lo,utc,hi in (commit["pre"],commit["post"]))
        require(signal["event"]=="trg31_decision" and commit["event"]=="trg32_journal_commit" and
                signal["generation"]==commit["generation"]==i and signal["assessmentRV"] and
                signal["workloadUID"]==header["WorkloadUID"] and signal["assessmentUID"]==header["AssessmentUID"] and
                signal["backend"]==cfg["Backend"] and signal["image"]==cfg["Image"] and
                commit["uid"]==cfg["JournalUID"] and commit["scope_sha256"]==scope and
                prev<signal["mono_before_ns"]<=signal["mono_after_ns"]<=pre["lo"] and
                pre["hi"]<=post["lo"] and when<=clock.add(pre)<=clock.add(post),"trace_clock")
        prev=post["hi"]
        require(commit["previous_rv"] and (oldrv is None or oldrv==commit["previous_rv"]) and
                commit["rv"] and commit["rv"]!=commit["previous_rv"] and commit["rv"] not in seen and
                set(data)=={"record","signature"},"trace_cas")
        oldrv=commit["rv"]
        seen.add(oldrv)
        encoded=data["record"].encode("ascii")
        key.verify(adapter.b64(data["signature"]), b"TRG32/decision/v1\n"+scope.encode()+b"\n"+encoded)
        rec=decode(encoded)
        require(commit["record_sha256"]==sha(encoded) and rec["Binding"]==header and rec["Generation"]==i and
                rec["State"]==signal["state"] and adapter.nanos(rec["Decided"])<=when,"trace_binding")
        for selected in actions:
            if selected["generation"]==i:
                proof=selected["proof"]
                require(all(selected[k]==v for k,v in signal.items()) and proof["journal_rv"]==oldrv and
                        proof["record"]==data["record"] and proof["signature"]==data["signature"],"choice")
        if i<withdrawal["generation"]:
            if signal["state"]=="TRUSTED":
                if authorized:
                    require(post["utc"]+EPS<through,"pre_grant_gap")
                else:
                    require(post["utc"]+EPS<begin,"pre_grant_late")
                authorized=True
                through=adapter.nanos(rec["Expires"])
            else:
                require(not authorized and when<begin and signal["state"]!="REVOKED","pre_interruption")
        elif i<restore["generation"]:
            require(authorized and signal["state"]=="REVOKED" and rec["Action"]=="quarantine" and
                    rec["Digest"]==decode(withdrawal["proof"]["record"])["Digest"] and
                    withdrawal["utc_ns"]+EPS<through,"reopened")
        elif when<last:
            require(signal["state"]=="TRUSTED" and rec["Action"]=="","recovery_interruption")
            if i>restore["generation"]:
                require(post["utc"]+EPS<through,"restore_gap")
            through=adapter.nanos(rec["Expires"])
    require(through>last+EPS,"truncated_lease")
    clock.check()


def arm_summary(get,pos,control):
    evidence=decode(get("evidence.json"))
    require(evidence["id"]==pos["id"] and evidence["engine_sha256"]==control["engines"][pos["arm"]]
            and evidence["campaign"]==control["campaign"] and evidence["exclusive"] is True
            and evidence["scope_sha256"]==adapter.scope_hash(evidence["config"]),"arm")
    cfg=evidence["config"]
    actions=signals(evidence,control)
    controller_trace(get("controller.jsonl"),evidence,actions)
    withdraw,replace,restore=actions
    main=evidence["main"]
    after=evidence["replacement"]
    begin=main["plan"]["start_ns"]
    next_begin=after["plan"]["start_ns"]
    before,after_snapshot=evidence["readiness"]
    final=next_begin+80*S
    inventory=readiness.check(before,control["nodes"],control["cluster_uid"],control["nv_images"],begin)
    cost_scope(evidence["cost_scope"],pos["arm"],cfg["Backend"],inventory)
    require(before["utc_ns"]<=begin and after_snapshot["utc_ns"]>=final and inventory==
            readiness.check(after_snapshot,control["nodes"],control["cluster_uid"],control["nv_images"],final),
            "nv_restart")
    require(abs(withdraw["request_ns"]-begin-10*S)<=50_000_000 and
            withdraw["request_ns"]<=withdraw["utc_ns"]<begin+20*S and
            abs(restore["request_ns"]-next_begin-60*S)<=50_000_000 and
            restore["request_ns"]<=restore["utc_ns"]<next_begin+65*S,"schedule")
    original,changed=(x["members"]["target"] for x in (main,after))
    require(begin+80*S<=evidence["replace_request_ns"]<=changed["ready_ns"]<=next_begin and
            original["uid"]!=changed["uid"] and original["container"]!=changed["container"] and
            withdraw["utc_ns"]<=replace["utc_ns"]<=next_begin+60*S,"recreation")
    require(main["plan"]["generation"]<=withdraw["generation"] and
            after["plan"]["generation"]<=replace["generation"],"generation_floor")
    for x,action in ((main,withdraw),(after,replace)):
        member=x["members"]["target"]
        pod=x["target_pod"]
        rec=decode(action["proof"]["record"])
        adapter.verify_lineage(pod,x["owner"],cfg,rec)
        require(adapter.identity(pod,cfg,member["uid"],pos["id"],member["node"])==member["container"]
                and pod["status"]["podIP"]==member["ip"] and pod["metadata"]["name"]==member["name"],
                "pod_uid")
        require(x["plan"]["workload_uid"]==withdraw["workloadUID"] and
                x["plan"]["assessment_uid"]==withdraw["assessmentUID"],"target_reference")
    a=tcp(get,"main",main,pos,control,cfg)
    b=tcp(get,"replacement",after,pos,control,cfg)
    values=dict(pos,withdraw_to_decision_ns=withdraw["utc_ns"]-withdraw["request_ns"],
                restore_to_decision_ns=restore["utc_ns"]-restore["request_ns"],
                untested_after_ready_ns=max(0,min(x["attempt_ns"] for x in b if "target" in (x["src"],x["dst"]))-changed["ready_ns"]))
    values.update(main_service(a,withdraw["utc_ns"]))
    values["withdraw_to_effective_ns"]=(values["withdraw_to_decision_ns"]+values["effective_start_ns"]
                                        if values["effective_start_ns"] is not None else None)
    values.update(recreated(b,restore["utc_ns"]))
    for label,trace,phase,start in (("main",a,main,begin),("replacement",b,after,next_begin)):
        witness=[x for x in trace if "witness" in (x["src"],x["dst"])]
        require(len(witness)==1280,"witness_count")
        values[label+"_witness_attempts"]=len(witness)
        values[label+"_witness_ok"]=sum(x["outcome"]=="ok" for x in witness)
        values[label+"_witness_availability"]=values[label+"_witness_ok"]/len(witness)
        values.update({label+"_"+k:v for k,v in costs(phase["resources"],start,pos["arm"],evidence["cost_scope"]).items()})
    if pos["arm"]=="NeuVector":
        values.update(verify_bridge(get("adapter.jsonl"),[original,changed,changed],actions))
        require(withdraw["utc_ns"]+values["withdraw_event_to_observed_ns"]<=begin+80*S and
                changed["ready_ns"]-EPS<=replace["utc_ns"]+values["replacement_event_to_patch_ns"] and
                replace["utc_ns"]+values["replacement_event_to_observed_ns"]<restore["request_ns"] and
                restore["utc_ns"]+values["restore_event_to_observed_ns"]<=final,"actuation_time")
    else:
        for k in adapter.ACTIONS:
            for field in ("adapter_calls","adapter_dispatch_ns","event_to_patch_ns","event_to_observed_ns",
                          "adapter_ns","adapter_call_cpu_ns"):
                values[k+"_"+field]=None
    values["restore_to_recovery_ns"]=(values["restore_to_decision_ns"]+values["recovery_ns"]
                                      if values["recovery_ns"] is not None else None)
    values["witness_ok"]=values["main_witness_ok"]+values["replacement_witness_ok"]==2560
    values["before_patch"]=(None if pos["arm"]!="NeuVector" or values["effective_start_ns"] is None else
                            values["effective_start_ns"]+EPS<values["withdraw_event_to_patch_ns"])
    values["comparison"]=("failed" if "failed" in (values["service"],values["recreated"]) else
        "inconclusive" if values["before_patch"] or not values["witness_ok"] or "inconclusive" in (values["service"],values["recreated"])
        else "censored" if values["recovery_censored"] else "observed" if values["recovery_15s"]
        else "late_recovery" if values["recovery_15s"] is False else "inconclusive")
    return values,begin,next_begin+80*S,withdraw["workloadUID"],withdraw["assessmentUID"]


def pair_summary(x,y):
    require(x["pair"]==y["pair"] and x["placement"]==y["placement"] and
            {x["arm"],y["arm"]}=={"TRG32","NeuVector"} and x["order"]==1 and y["order"]==2,"incomplete_pair")
    a,b=(x,y) if x["arm"]=="TRG32" else (y,x)
    result=dict(pair=x["pair"],placement=x["placement"],first=x["arm"],
                trg=a["comparison"],nv=b["comparison"],
                comparable="inconclusive" not in (a["comparison"],b["comparison"]) and
                a["witness_ok"] and b["witness_ok"])
    for k in ("withdraw_to_decision_ns","withdraw_to_effective_ns","effective_start_ns","confirmation_ns","recovery_ns",
              "restore_to_recovery_ns","main_witness_ok","replacement_witness_ok","main_total_cpu_ns","main_peak_sum_rss_bytes",
              "replacement_total_cpu_ns","replacement_peak_sum_rss_bytes",
              "in_new_on_time","out_new_on_time","in_persistent_on_time","out_persistent_on_time",
              "in_new_responses","out_new_responses","in_persistent_responses","out_persistent_responses"):
        # Never turn missing/censored values into zero. Keep adverse outcomes visible.
        result["nv_minus_trg_"+k]=None if not result["comparable"] or a[k] is None or b[k] is None else b[k]-a[k]
    for phase in ("main","replacement"):
        for field in ("adapter_cpu_ns","adapter_peak_rss_bytes"):
            result["nv_"+phase+"_"+field]=b[phase+"_"+field]
    for key in ("effective_start_ns","confirmation_ns","recovery_ns"):
        diff=result["nv_minus_trg_"+key]
        for side,sign in (("lower",-1),("upper",1)):
            result["nv_minus_trg_"+key+"_"+side]=None if diff is None else diff+sign*2*EPS
    return result


def read_pair(roots,name):
    files=[root/name for root in roots]
    require(all(p.resolve()==p and p.is_file() and 0<p.stat().st_size<=64*1024**2 for p in files)
            and not files[0].samefile(files[1]),"file")
    data=files[0].read_bytes()
    require(data==files[1].read_bytes(),"backup")
    return data


def replay(left,right,seal):
    roots=[Path(v).resolve(strict=True) for v in (left,right)]
    require(roots[0]!=roots[1] and adapter.HEX.fullmatch(seal),"copies")
    data=read_pair(roots,"index.json")
    require(sha(data)==seal,"seal")
    root=decode(data)
    require(root["plan_sha256"]==sha(pack(plan())) and root["scope"]=="approved-lab-only" and
            root["campaign"] and len(set(root["nodes"]))==len(root["nodes"])==2 and
            set(root["engines"])=={"TRG32","NeuVector"} and len(set(root["engines"].values()))==2 and
            all(adapter.HEX.fullmatch(x) for x in root["engines"].values()),"admission")
    arms=root["arms"]
    require(len(arms)==16,"incomplete_series")
    rows=[]
    known=set()
    previous=0
    for pos,pin in zip(positions(),arms):
        ident=pos["id"]
        require(pin["id"]==ident,"order")
        seen=set()
        def get(name):
            body=read_pair(roots,ident+"/"+name)
            require(name not in seen and sha(body)==pin["files"][name],"pin")
            seen.add(name)
            return body
        row,start,end,workload,assessment=arm_summary(get,pos,root)
        require(set(pin["files"])==seen and start>previous+EPS and workload not in known and
                assessment not in known,"reuse")
        previous=end
        known.update((workload,assessment))
        row["evidence_sha256"]=pin["files"]["evidence.json"]
        rows.append(row)
    return rows,[pair_summary(x,y) for x,y in zip(rows[::2],rows[1::2])]


def csv_bytes(rows):
    buf=io.StringIO()
    wr=csv.DictWriter(buf,fieldnames=rows[0].keys(),lineterminator="\n")
    wr.writeheader()
    for row in rows:
        wr.writerow({k:"NA" if value is None else value for k,value in row.items()})
    return buf.getvalue().encode()


if __name__=="__main__":
    try:
        if len(sys.argv)!=5:raise ValueError("arguments")
        left,right,seal,dest=sys.argv[1:]
        arms,pairs=replay(left,right,seal)
        payload=[(name,csv_bytes(data)) for name,data in (("arms.csv",arms),("pairs.csv",pairs))]
        path=Path(dest)
        path.mkdir(mode=0o700,parents=False,exist_ok=False)
        for name,value in payload:
            with (path/name).open("xb") as f:f.write(value)
        print("verified arms=16 pairs=8")
    except Exception:
        print("incomplete_or_unverified; no comparison authorized",file=sys.stderr)
        raise SystemExit(3)
