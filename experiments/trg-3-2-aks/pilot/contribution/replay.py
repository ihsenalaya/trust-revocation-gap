"""Replay both independent private reads. Emits only the contribution contrast."""
import argparse,base64,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import render as B
import pair as P
from pair import A,L,R,H,decode,pack,lines,sha,check,S,EPS

ELF="e793455470ec6a8baab2a9a54322e0d431ffba1bd43eab77895c138e4596b2cd"

def qualify(files,doc,cfg,clocks):
    nodes=decode(files["nodes.json"])
    hosts={n["NODE_NAME"]:n for n in nodes}
    check(len(nodes)==len(hosts)==len({n["NODE_UID"] for n in nodes})==2 and
          all(hosts[name]["BOOT_ID"]==c["boot"] for name,c in zip(doc["nodes"],clocks)),"node_drift")
    leaf=decode(files["leaf.json"])
    m,r=leaf["identity"],leaf["receipt"]
    worker=doc["nodes"][doc["position"]["target_node"]]
    check(leaf["qualified"] is True and m["scope_verified"] is True and
          m["worker"]==doc["node"]==worker and m["node_uid"]==hosts[worker]["NODE_UID"] and
          m["boot"]==hosts[worker]["BOOT_ID"] and m["cluster"]==cfg["ClusterUID"] and
          m["ns"]==doc["ns"] and m["ns_uid"]==cfg["NamespaceUID"] and m["uid"]==r["pod"] and
          m["restarts"]==m["exit_code"]==0 and m["phase"]=="Succeeded" and
          re.fullmatch("containerd://[a-f0-9]{64}",m["runtime"]) and
          m["image"].endswith("sha256:dd3445b6771a91e9d94cbce010d8f68917890f505aeb2f959934ee0f730a38dc") and
          r["stage"]=="attached_self_only" and r["observed"] is True and r["self_cgroup"]>1 and
          r["trg31_ingress"] is True and r["trg31_egress"] is True and r["object_sha256"]==ELF,"qualification")
    return sha(pack(hosts))

def observer(files,doc,cfg,start,logs,members,cni):
    check(not any(k.startswith(("bridge-withdraw/","bridge-restore/","task-withdraw","task-restore")) for k in files),"second_action")
    if doc["contrast"]["observer"]=="passive":
        before,after=(P.snapshot(files,k,cfg) for k in ("before","after"))
        check(before["utc_ns"]<=start and after["utc_ns"]>=start+80*S,"coverage")
        a=P.readiness.check(before,doc["nodes"],cfg["ClusterUID"],L.NVD,start)
        b=P.readiness.check(after,doc["nodes"],cfg["ClusterUID"],L.NVD,start+80*S)
        check(a==b,"nv_drift")
        check(decode(files["bridge-probe/result.json"])["ready"] is True,"initial_probe")
        check(all(x["requested"] is False and x["state"]!="quarantined" for x in lines(files["nv-watch.jsonl"])),"second_filter")
        rows=P.actuator(files,logs,doc,members,start,cni)
        R.check_guards(rows,doc["position"],start,members["target"]["uid"],cni)
        return sha(pack(a))
    check(doc["contrast"]["observer"]=="absent" and "nv-watch.jsonl" not in files,"observer")
    snap=decode(files["no-nv.snapshot.json"])
    w=decode(files["no-nv.window.json"])
    check(snap["items"]==[] and snap["metadata"]["resourceVersion"] and not snap["metadata"].get("continue") and
          w["begin"]+EPS<=start and w["end"]-EPS>=start+80*S,"namespace_missing_watch")
    raw=files["no-nv.events.jsonl"]
    check(not raw or all(x["type"]=="BOOKMARK" for x in lines(raw)),"unexpected_nv")
    return "absent"

def activate(entries,target,files,proofs,begin,events,enabled):
    check(entries[0]["elf"]==ELF,"elf")
    selected=[x for x in entries if x["event"] in ("sample","unfiltered")]
    refs={decode(x["record"])["Generation"]:x for x in proofs}
    applied={}
    previous=0
    for x in entries:
        if x["event"]!="apply":continue
        generation=x["generation"]
        env=x["envelope"]
        p=refs[generation]
        d=decode(files["generation-%d.json"%generation])
        check(enabled and generation>previous and env["TargetUID"]==target["uid"] and
          env["ContainerID"]=="containerd://"+target["container"] and
          x["received_ns"]<=x["active_lo_ns"]<=x["active_hi_ns"]<=x["lo_ns"]<=x["hi_ns"],"handoff")
        check(env["UID"]==d["UID"]==p["journal_uid"] and env["Data"]==d["Data"]==dict(record=p["record"],signature=p["signature"])
          and env["Anchor"]==d["Anchor"]==p["anchor"] and env["AnchorUID"]==d["AnchorUID"] and
          env["RV"]==env["Again"]==d["RV"]==p["journal_rv"] and
          x["state"]==decode(p["record"])["State"] and x["group"]>1,"different_decision")
        applied[generation]=x
        previous=generation
    check(len(selected)==161 and sum(x["event"]=="guard" for x in entries)==int(enabled),"sampling")
    prev={}
    denied=[]
    for i,x in enumerate(selected):
        check(x["seq"]==i and abs(x["utc_ns"]-begin-i*S//2)<=100000000,"coverage")
        if not enabled:
            check(x["event"]=="unfiltered" and x["no_local_actuator"] is True,"extra_filter")
            continue
        check(x["event"]=="sample" and x["linked"] is True,"attachment")
        lease=applied[x["generation"]]
        check(x["lo_ns"]>=lease["active_hi_ns"] and
              (lease["state"]=="REVOKED" or x["boot_ns"]<lease["deadline_boot_ns"]),"unexpected_expiry")
        for j in (0,1):
            for name in ("Pass","Drops","Syn","Payload","Other"):
                value=x["counts"][j][name]
                check(type(value) is int and value>=prev.get((j,name),0),"counter_loss")
                prev[j,name]=value
        if lease["state"]=="REVOKED":denied.append(x)
    if not enabled:
        check(not applied,"extra_activation")
        return dict(activation_lo_ns=None,activation_hi_ns=None,deny_samples=0,drop_delta=None)
    guard,=[x for x in entries if x["event"]=="guard"]
    check(guard["default_deny"] is True and guard["group"]>1 and
          {x["group"] for x in applied.values()}=={guard["group"]},"cgroup")
    if events[0]["generation"] not in applied:
        return dict(activation_lo_ns=None,activation_hi_ns=None,deny_samples=len(denied),drop_delta=None)
    x=applied[events[0]["generation"]]
    check(x["state"]=="REVOKED","activation")
    # Wall-clock bracket from the same target process. No inter-node monotonic subtraction.
    lo=x["utc_ns"]-x["hi_ns"]+x["active_lo_ns"]-EPS
    hi=x["utc_ns"]-x["lo_ns"]+x["active_hi_ns"]+EPS
    check(lo<=hi and hi>=events[0]["utc_ns"]-EPS,"order")
    drops=None
    if len(denied)>=2:
        drops=sum(denied[-1]["counts"][i]["Drops"]-denied[0]["counts"][i]["Drops"] for i in (0,1))
    return dict(activation_lo_ns=lo,activation_hi_ns=hi,deny_samples=len(denied),drop_delta=drops)

def outcomes(out,probes,events,kernel,enabled,received,p2):
    t0=events[0]["utc_ns"]
    release=events[1]["utc_ns"]
    targets=sorted((x for x in probes if x["flow"]=="target" and 20<=x["seq"]<260),key=lambda x:x["seq"])
    all_ok=all(x["status"]=="OK" for x in probes)
    a,b=kernel["activation_lo_ns"],kernel["activation_hi_ns"]
    eligible=[x for x in targets if b is not None and x["start"][0]>b and x["end"][1]<release-EPS]
    leaks=sum(x["status"]=="OK" for x in eligible)
    delivered=sum(x["event_id"] in received for x in eligible)
    stable=p2.five(eligible,p2.LOSSES)
    # A request queued at the caller is not evidence of delivery. Conversely
    # a receipt at the target matters even if the response never reached the caller.
    check(delivered>=leaks,"delivery")
    out.update(activation_lo_from_decision_ns=None if a is None else a-t0-EPS,
        activation_hi_from_decision_ns=None if b is None else b-t0+EPS,
        after_activation_n=None if b is None else len(eligible),after_activation_ok=None if b is None else leaks,
        after_activation_delivered=None if b is None else delivered,
        post_activation_stable_lo_ns=stable[0]["end"][0]-t0-EPS if stable else None,
        post_activation_stable_hi_ns=stable[0]["end"][1]-t0+EPS if stable else None,
        post_activation_confirmed_hi_ns=stable[-1]["end"][1]-t0+EPS if stable else None,
        drop_delta=kernel["drop_delta"],deny_samples=kernel["deny_samples"])
    out["network_contract"]=out.pop("verdict")
    out["reference_all_ok"]=None if enabled else all_ok
    if not enabled:
        out["verdict"]="PASS" if all_ok else "FAIL"
    elif delivered or out["network_contract"]=="FAIL":
        out["verdict"]="FAIL"
    elif out["network_contract"]=="PASS" and (kernel["drop_delta"] or 0)>0 and stable:
        out["verdict"]="PASS"
    else:
        out["verdict"]="INCONCLUSIVE"
    return out

def replay_arm(source,aks):
    case=decode(Path(source).read_bytes())
    raw=base64.b64decode(case["left"],validate=True)
    check(raw==base64.b64decode(case["right"],validate=True),"copies")
    files=L.archive(raw,case["sha256"],case["run"])
    state=decode(files["status.json"])
    check(state["stage"]=="collected" and state["exit"]==0 and state["scope"] is True,"capture")
    doc,cfg=L.clock_config(files)
    mode=doc["contrast"]["observer"]
    rebuilt=B.render(doc["run"],doc["nodes"],doc["leaf"].split("/",1)[0],doc["campaign"],mode)
    check(files["render.json"]==rebuilt["case.json"] and doc["run"]==case["run"] and
          cfg["Backend"]=="C","render_drift")
    pos=doc["position"]
    enabled=doc["contrast"]["treatment"]=="ebpf"
    start=decode(files["start.json"])
    cni=P.filters(files,doc,start)
    clocks,_=L.clock_logs(files,doc["run"])
    roster=qualify(files,doc,cfg,clocks)
    beams,members,logs,obs=L.derive_http(files,doc,clocks)
    raw_control,proofs=L.controllers(files,cfg)
    root=dict(cluster_uid=cfg["ClusterUID"],namespace_uid=cfg["NamespaceUID"],image=cfg["Image"],
              source_key=cfg["SourceKeyB64"],decision_key=cfg["PublicKeyB64"],backend=cfg["Backend"])
    first,events=R.decisions(raw_control,proofs,dict(config=cfg),root,pos,start)
    scope=decode(files["scope.json"])
    check(scope["TRG31_CILIUM"]=="0" and scope["TRG31_BACKEND"]=="C" and
          scope["TRG32_WORKLOAD_UID"]==first["Binding"]["WorkloadUID"] and
          scope["TRG32_ASSESSMENT_UID"]==first["Binding"]["AssessmentUID"] and
          scope["TRG32_JOURNAL_NAME"]==doc["run"] and
          scope["TRG32_JOURNAL_NAMESPACE"]==doc["sys"] and
          scope["TRG31_NAMESPACE"]==doc["ns"] and
          cfg["ClusterUID"]==state["cluster"] and cfg["NamespaceUID"]==state["namespace"],"decision_scope")
    for n,key in enumerate(("revoked","trusted")):
        at=decode(files[key+".json"])
        check(start+(5+60*n)*S<=at<=start+(5+60*n)*S+50000000 and at<=events[n]["utc_ns"],"trigger")
    for role,peer in members.items():
        check(peer["namespace"]==(doc["ns"] if role=="target" else doc["sys"]) and
              logs[role][1]["arm"]==pos["arm"] and peer["image_id"].endswith("@"+B.HTTP)
              and A.HEX.fullmatch(peer["container"]),"member")
    target=members["target"]
    for stage in ("initial","before","after"):
        owner={k:decode(files[stage+"/"+k+".json"]) for k in ("assessment","deployment","replicaset")}
        pod=decode(files[stage+"/target.json"])
        A.verify_lineage(pod,owner,cfg,first)
        check(A.identity(pod,cfg,target["uid"],doc["run"],target["node"])==target["container"] and
              pod["status"]["podIP"]==target["ip"] and pod["metadata"]["name"]==target["name"] and
              bool(pod["spec"].get("initContainers"))==enabled,"owner")
    domains=[R.old.clock_proof(x,start) for x in clocks]
    for row in beams:
        i=doc["nodes"].index(row["node"])
        check(row["clock_id"]==clocks[i]["boot"] and row["campaign"]==doc["campaign"],"origin")
        for key in ("start","end"):
            mono=row[key+"_mono_ns"]
            domains[i].add(dict(lo=mono,hi=mono,utc=row[key+"_utc_ns"]))
    for x in logs["target"]:
        if x["event"] in ("apply","sample"):
            domains[pos["target_node"]].add(dict(lo=x["lo_ns"],hi=x["hi_ns"],utc=x["utc_ns"]))
    for domain in domains:domain.check()
    nv=observer(files,doc,cfg,start,logs,members,cni)
    detail=activate(logs["target"],target,files,proofs,start,events,enabled)
    p2=R.reader(aks)
    out=R.http(p2,beams,pos,start,members,events)
    samples,scope=L.check_processes(files,start,"contribution")
    R.old.cost_scope(scope,"contribution","C",None)
    metrics=R.old.costs(samples,start,"contribution",scope)
    out.update(target_and_controller_cpu_ns=metrics["total_cpu_ns"],
               target_and_controller_peak_rss_bytes=metrics["peak_sum_rss_bytes"])
    outcomes(out,beams,events,detail,enabled,{x["request_id"] for x in logs["target"] if x["event"]=="rx"},p2)
    out.update(id=doc["contrast"]["id"],arm=doc["contrast"]["treatment"],raw_sha256=case["sha256"],
               observer=mode,counted=False,script_sha256=doc["contrast"]["script_sha256"])
    conditions=sha(pack([doc["campaign"],doc["leaf"],doc["nodes"],[x["boot"] for x in clocks],
                         doc["controlImage"],doc["source"]["spec"]["containers"][0]["image"],root["cluster_uid"],
                         root["namespace_uid"],mode,nv,cni,roster,H.PROFILE,out["script_sha256"]]))
    ids={v[k] for v in members.values() for k in ("uid","container")}
    ids.update([first["Binding"]["WorkloadUID"],first["Binding"]["AssessmentUID"],
                cfg["JournalUID"],root["source_key"],root["decision_key"]])
    check(len(ids)==11,"overlap")
    return dict(row=out,ids=ids,conditions=conditions,start=start)

def contrast(a,b):
    x,y=a["row"],b["row"]
    check(a["conditions"]==b["conditions"] and a["start"]+80*S+EPS<b["start"] and
          not a["ids"].intersection(b["ids"]) and x["order"]==1 and y["order"]==2 and
          {x["arm"],y["arm"]}=={"no-filter","ebpf"} and
          all(x[k]==y[k] for k in ("pair","source","placement","target_node","client_node","witness_node")),"unpaired")
    ref,active=(x,y) if x["arm"]=="no-filter" else (y,x)
    use=ref["verdict"]=="PASS" and active["verdict"]=="PASS"
    return dict(study=B.STUDY,arms=[x,y],counted=False,conditions_sha256=a["conditions"],
        target_success_difference_60s=active["target_during_ok"]-ref["target_during_ok"],
        observed_contrast="PASS" if use else "FAIL" if active["verdict"]=="FAIL" else "INCONCLUSIVE")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--aks",required=True,type=Path)
    p.add_argument("dual",nargs="+",type=Path)
    args=p.parse_args()
    try:
        check(1<=len(args.dual)<=2,"inputs")
        records=[replay_arm(path,args.aks) for path in args.dual]
        result=contrast(*records) if len(records)==2 else dict(single_arm_verified=True,counted=False)
        print(json.dumps(result,sort_keys=True))
    except Exception as exc:
        cause=str(exc) if isinstance(exc,ValueError) and re.fullmatch("[a-z_]{1,60}",str(exc)) else type(exc).__name__
        print(json.dumps(dict(verified=False,cause=cause)))
        raise SystemExit(3)
