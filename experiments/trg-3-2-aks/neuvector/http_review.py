"""Read sealed HTTP pairs without any live access or changes to the TCP plan."""
import argparse
from pathlib import Path
import sys
import types
sys.path.insert(0,str(Path(__file__).resolve().parent))
import adapter as A
import http_plan as H
import readiness
import review as old
from plan import TARGET_NS, PEER_NS, S, EPS, pack, decode, sha, require

HERE=Path(__file__).resolve().parent
STEP=S//4
MS=10**6


def reader(aks):
    body=(Path(aks)/"direct88/p2/p2analyze.py").read_bytes().replace(b"\r\n",b"\n")
    require(sha(body)==H.READER,"p2_reader_drift")
    p=types.ModuleType("direct88_p2")
    exec(compile(body,"direct88/p2/p2analyze.py","exec"),p.__dict__)
    require(all(p.PLAN[x["source"]]==(x["stimulus"],x["placement"]) for x in H.positions()),
            "p2_plan_drift")
    return p


def check_guards(rows,pos,begin,uid,cni):
    """Independent observer on the two actuators. No inference from HTTP silence."""
    require(len(rows)==161,"guards")
    expected=pos["arm"]
    samples=[]
    for i,x in enumerate(rows):
        require(x["seq"]==i and abs(x["utc_ns"]-begin-i*S//2)<=100*MS and x["uid"]==uid and
                x["cluster_cni_sha256"]==cni and x["lost"]==0 and x["other_deny_uids"]==[] and
                x["witness_deny_uids"]==[] and type(x["trg_deny"]) is bool and
                type(x["nv_quarantine"]) is bool and x["trg_linked"] is (pos["arm"]=="TRG32"),
                "filter_inventory")
        if x["trg_deny"] or x["nv_quarantine"]:
            require(not (x["trg_deny"] and x["nv_quarantine"]) and
                    expected==("TRG32" if x["trg_deny"] else "NeuVector"),"double_or_wrong_filter")
            samples.append(x["utc_ns"])
    return samples


def decisions(raw,proofs,evidence,root,pos,begin):
    """Read each signed grant, withdrawal and journal CAS. Controls must stay trusted."""
    cfg=evidence["config"]
    require(cfg["ClusterUID"]==root["cluster_uid"] and cfg["Image"]==root["image"] and
            cfg["NamespaceUID"]==root["namespace_uid"] and cfg["PublicKeyB64"]==root["decision_key"] and
            cfg["SourceKeyB64"]==root["source_key"] and cfg["Backend"]==root["backend"],"trust_root")
    rows=list(old.V.rows(raw))
    require(len(rows)==2*len(proofs)>0,"records")
    clock=old.V.Clock()
    scope=A.scope_hash(cfg)
    rv=None
    seen=set()
    binding=None
    expiry=0
    last_mono=0
    withdrawal=restore=None
    first=previous_record=None
    signal=begin+5*S
    for i,(event,commit,p) in enumerate(zip(rows[::2],rows[1::2],proofs),1):
        when=clock.add(dict(lo=event["mono_before_ns"],utc=event["utc_ns"],hi=event["mono_after_ns"]))
        pre,post=(dict(lo=lo,utc=utc,hi=hi) for lo,utc,hi in (commit["pre"],commit["post"]))
        require(event["event"]=="trg31_decision" and commit["event"]=="trg32_journal_commit" and
                last_mono<event["mono_before_ns"]<=event["mono_after_ns"]<=pre["lo"] and
                pre["hi"]<=post["lo"] and when<=clock.add(pre)<=clock.add(post) and
                commit["uid"]==cfg["JournalUID"] and commit["scope_sha256"]==scope and
                commit["data"]==dict(record=p["record"],signature=p["signature"]) and
                commit["record_sha256"]==sha(p["record"].encode()) and
                commit["previous_rv"] and (rv is None or rv==commit["previous_rv"]) and
                commit["previous_rv"]!=commit["rv"]==p["journal_rv"] and commit["rv"] not in seen,
                "cas")
        rv=commit["rv"]
        seen.add(rv)
        last_mono=post["hi"]
        trusted=event["state"]=="TRUSTED"
        # A renewal only extends a current grant. Never use it to release
        # a revoked instance or to obtain the initial authorization.
        renew=trusted and previous_record is not None and previous_record["State"]=="TRUSTED"
        d=A.verify_record(cfg,p,"restore" if trusted else "withdraw",when,renewal=renew)
        if previous_record and (trusted or previous_record["State"]=="TRUSTED"):
            require(d["Version"]>previous_record["Version"] and
                    A.nanos(d["Issued"])>A.nanos(previous_record["Issued"]),"stale_source")
        previous_record=d
        if binding is None:
            binding=d["Binding"]
            first=d
            require(trusted and post["utc"]+EPS<begin,"late_grant")
        require(event["generation"]==d["Generation"]==commit["generation"]==i and
                d["Binding"]==binding and event["state"]==d["State"] and event["assessmentRV"] and
                event["workloadUID"]==binding["WorkloadUID"] and event["assessmentUID"]==binding["AssessmentUID"]
                and event["image"]==cfg["Image"] and event["backend"]==cfg["Backend"],"binding")
        if trusted:
            if withdrawal and restore is None:
                old_event,revoked=withdrawal
                require(when>=signal+60*S and A.nanos(d["Issued"])>=signal+60*S-EPS and d["Version"]>revoked["Version"] and
                        A.nanos(d["Issued"])>A.nanos(revoked["Issued"]),"stale_restore")
                restore=event
            elif expiry:
                require(post["utc"]+EPS<expiry,"broken_lease")
            expiry=A.nanos(d["Expires"])
        else:
            require(pos["stimulus"]=="quarantine" and restore is None and signal<=when<signal+60*S,
                    "unexpected_withdrawal")
            if not withdrawal:
                require(when+EPS<expiry and A.nanos(d["Issued"])>=signal-EPS,"expired_before_signal")
                withdrawal=(event,d)
            else:
                require(withdrawal[1]["Digest"]==d["Digest"] and
                        withdrawal[1]["Version"]==d["Version"],"changed_withdrawal")
    clock.check()
    require(bool(withdrawal)==bool(restore)==(pos["stimulus"]=="quarantine")
            and expiry>begin+80*S+EPS,"incomplete_decisions")
    return first,([withdrawal[0],restore] if restore else [])


def http(p,rows,pos,begin,members,events):
    """Rows are p2/1 plus independent connection IDs. Use scheduled slots, not reply times."""
    groups=p.streams(rows,pos["placement"])
    planned=begin+5*S
    require(len(events)==(2 if pos["stimulus"]=="quarantine" else 0),"signal")
    ref=events[0]["utc_ns"] if events else planned
    actions=set()
    out=dict(pos)
    for flow,stream in groups.items():
        local=flow.endswith("_health")
        dst=members[flow.split("_")[0]]
        src=dst if local else members["client"]
        require(len(stream)==320,"stream_length")
        for i,x in enumerate(stream):
            slot=begin+i*STEP
            require(x["seq"]==i and x["attempt"]==pos["id"] and
                    x["node"]==src["node"] and x["observer_uid"]==src["uid"] and x["dest_uid"]==dst["uid"] and
                    (local or (x["source_ip"]==src["ip"] and x["dest_ip"]==dst["ip"])) and
                    x["connection"]=="close" and x["method"]=="GET" and x["path"]=="/" and
                    x["connection_id"] and x["connection_id"] not in actions and x["retry"]==0 and
                    x["status"] not in ("PROBE_ERROR","IDENTITY_ERROR") and
                    slot<=x["start"][0]<=x["start"][1]<=slot+50*MS and
                    x["start"][1]-x["start"][0]<=2*EPS and x["end"][1]-x["end"][0]<=2*EPS and
                    x["end"][1]<=slot+STEP,"slot")
            actions.add(x["connection_id"])
        for key,part in (("before",stream[:20]),("during",stream[20:260]),("after",stream[260:])):
            out[flow+"_"+key+"_n"]=len(part)
            out[flow+"_"+key+"_ok"]=sum(x["status"]=="OK" for x in part)
    target=groups["target"]
    treatment=target[20:260]
    eligible=[x for x in treatment if x["start"][0]>ref+EPS]
    successes=[x for x in eligible if x["status"]=="OK"]
    stable=p.five(eligible,p.LOSSES) if events else []
    recovery=p.five([x for x in target[260:] if x["start"][0]>events[1]["utc_ns"]+EPS],{"OK"}) if events else []
    baseline=all(x["status"]=="OK" for s in groups.values() for x in s[:20])
    witness=all(x["status"]=="OK" for f,s in groups.items() if f!="target" for x in s)
    returns=sum(x["status"]=="OK" for x in eligible if x["seq"]>stable[-1]["seq"]) if stable else None
    early=sum(x["status"] in p.LOSSES and x["end"][1]<ref-EPS for x in treatment)
    out.update(baseline_ok=baseline,witness_health_ok=witness,
               loss_before_decision=early if events else None,
               decision_after_signal_ns=ref-planned if events else None,
               post_decision_n=len(eligible) if events else None,
               post_decision_ok=len(successes) if events else None,
               returns_after_confirmation=returns,restored=bool(recovery) if events else None,
               attribution="INCONCLUSIVE",stable_censored=not stable if events else None)
    for label,x,t in (("stable_start",stable[0] if stable else None,ref),
                      ("confirmed",stable[-1] if stable else None,ref),
                      ("last_ok",successes[-1] if events and successes else None,ref),
                      ("recovery",recovery[-1] if recovery else None,events[1]["utc_ns"] if events else None)):
        out[label+"_lo_ns"]=x["end"][0]-t-EPS if x else None
        out[label+"_hi_ns"]=x["end"][1]-t+EPS if x else None
    out["verdict"]=("INCONCLUSIVE" if not baseline else "FAIL" if not witness else
                    "FAIL" if not events and any(x["status"]!="OK" for x in target) else
                    "FAIL" if events and (not recovery or returns) else
                    "INCONCLUSIVE" if events and early else "CENSORED" if events and not stable else "PASS")
    return out


def arm(get,p,pos,root):
    e=decode(get("evidence.json"))
    cfg=e["config"]
    begin=e["start_ns"]
    end=begin+80*S
    require(e["id"]==pos["id"] and e["campaign"]==root["campaign"] and e["exclusive"] is True and
            e["engine_sha256"]==root["engines"][pos["arm"]] and
            sha(pack(e["conditions"]))==root["conditions_sha256"] and e["conditions"]==root["conditions"] and
            abs(e["stimulus_utc_ns"]-begin-5*S)<=50*MS and abs(e["release_utc_ns"]-begin-65*S)<=50*MS and
            e["probe_sha256"]==root["probe_sha256"] and e["scope_sha256"]==A.scope_hash(cfg),"arm")
    before,after=e["readiness"]
    inventory=readiness.check(before,root["nodes"],root["cluster_uid"],root["nv_images"],begin)
    require(before["utc_ns"]<=begin and after["utc_ns"]>=end and inventory==
            readiness.check(after,root["nodes"],root["cluster_uid"],root["nv_images"],end),"runtime_drift")
    old.cost_scope(e["cost_scope"],pos["arm"],cfg["Backend"],inventory)
    clocks=[old.clock_proof(x,begin) for x in e["clocks"]]
    require(len(clocks)==2 and len({c["boot"] for c in e["clocks"]})==2,"domains")
    old.check_sync(e["exchanges"],begin,clocks)
    first,events=decisions(get("controller.jsonl"),e["proofs"],e,root,pos,begin)
    if events:
        require(events[0]["utc_ns"]>=e["stimulus_utc_ns"] and events[1]["utc_ns"]>=e["release_utc_ns"],"event_order")
    members=e["members"]
    require(set(members)==set(old.V.ROLES),"members")
    for role,m in members.items():
        require(m["namespace"]==(TARGET_NS if role=="target" else PEER_NS) and
                m["node"]==root["nodes"][pos[role+"_node"]] and m["image"]==cfg["Image"] and
                m["image_id"].endswith("@"+cfg["Image"].split("@")[1]) and
                A.HEX.fullmatch(m["container"]) and m["uid"] and m["restart_count"]==0 and
                m["ready_ns"]<=begin and m["alive_until_ns"]>=end,"participant")
    require(len({x["container"] for x in members.values()})==3,"container_reuse")
    t=members["target"]
    pod=e["target_pod"]
    A.verify_lineage(pod,e["owner"],cfg,first)
    require(A.identity(pod,cfg,t["uid"],pos["id"],t["node"])==t["container"] and
            pod["status"]["podIP"]==t["ip"] and pod["metadata"]["name"]==t["name"],"target")
    old.runtime(e["observations"],members,begin)
    act=check_guards(list(old.V.rows(get("guards.jsonl"))),pos,begin,t["uid"],root["cni_sha256"])
    probes=list(old.V.rows(get("http.jsonl")))
    for x in probes:
        worker=root["nodes"].index(x["node"])
        require(x["campaign"]==root["campaign"] and x["clock_id"]==e["clocks"][worker]["boot"],"origin")
        for field in ("start","end"):
            utc=x[field+"_utc_ns"]
            mono=x[field+"_mono_ns"]
            require(x[field][0]<=utc<=x[field][1],"calibration")
            clocks[worker].add(dict(lo=mono,hi=mono,utc=utc))
    for c in clocks:c.check()
    out=http(p,probes,pos,begin,members,events)
    out.update(old.costs(e["resources"],begin,pos["arm"],e["cost_scope"]))
    out.update(filter_observations=len(act),nv_dispatch_ns=None,nv_observed_ns=None)
    if pos["arm"]=="NeuVector" and events:
        b=old.verify_bridge(get("adapter.jsonl"),[t,t],events,http=True)
        require(events[0]["utc_ns"]+b["withdraw_event_to_observed_ns"]<events[1]["utc_ns"] and
                events[1]["utc_ns"]+b["restore_event_to_observed_ns"]<=end,"actuation_time")
        out["nv_dispatch_ns"]=b["withdraw_event_to_patch_ns"]
        out["nv_observed_ns"]=b["withdraw_event_to_observed_ns"]
        if out["confirmed_hi_ns"] is not None and out["confirmed_hi_ns"]<out["nv_dispatch_ns"]-EPS:
            if out["verdict"]=="PASS":out["verdict"]="INCONCLUSIVE"
    if not events and act:out["verdict"]="FAIL"
    if events and (not act or act[0]<events[0]["utc_ns"]-EPS or act[-1]>=end-EPS):
        if out["verdict"]=="PASS":out["verdict"]="INCONCLUSIVE"
    identities={m["uid"] for m in members.values()}|{first["Binding"]["WorkloadUID"],first["Binding"]["AssessmentUID"]}
    require(len(identities)==5,"identity_collision")
    identities.update("container:"+m["container"] for m in members.values())
    return out,begin,end,identities


def difference(first,second):
    require(first["pair"]==second["pair"] and first["order"]==1 and second["order"]==2 and
            {first["arm"],second["arm"]}=={"TRG32","NeuVector"} and
            all(first[k]==second[k] for k in ("source","stimulus","placement","target_node","client_node")),
            "unpaired")
    trg,nv=(first,second) if first["arm"]=="TRG32" else (second,first)
    row=dict(pair=trg["pair"],source=trg["source"],stimulus=trg["stimulus"],placement=trg["placement"],
             first=first["arm"],trg=trg["verdict"],nv=nv["verdict"])
    for key in ("target_before_ok","target_during_ok","target_after_ok","witness_during_ok",
                "total_cpu_ns","peak_sum_rss_bytes","post_decision_ok","post_decision_n"):
        row["nv_minus_trg_"+key]=None if nv[key] is None or trg[key] is None else nv[key]-trg[key]
    for metric in ("stable_start","confirmed","recovery"):
        for side,other in (("lo","hi"),("hi","lo")):
            key=metric+"_"+side+"_ns"
            a=nv[key]
            b=trg[metric+"_"+other+"_ns"]
            row["nv_minus_trg_"+key]=(a-b if a is not None and b is not None and
                                      "INCONCLUSIVE" not in (trg["verdict"],nv["verdict"]) else None)
    return row


def replay(left,right,seal,aks,*,pair=None):
    """The pair seal is independent of the global index and still pins the full plan."""
    require(pair is None or type(pair) is int and 1<=pair<=8,"pair_number")
    positions=[x for x in H.positions() if pair is None or x["pair"]==pair]
    index="index.json" if pair is None else f"index-pair-{pair:02d}.json"
    p=reader(aks)
    dirs=[Path(x).resolve(strict=True) for x in (left,right)]
    require(dirs[0]!=dirs[1] and A.HEX.fullmatch(seal),"copies")
    data=old.read_pair(dirs,index)
    require(sha(data)==seal and (HERE/"http_plan.json").read_bytes()==pack(H.plan())+b"\n","seal")
    root=decode(data)
    require(("pair" not in root if pair is None else type(root["pair"]) is int and root["pair"]==pair)
            and type(root["arms"]) is list and len(root["arms"])==len(positions)==(16 if pair is None else 2),
            "incomplete_or_foreign_pair")
    require(root["plan_sha256"]==sha(pack(H.plan())) and root["scope"]=="approved-lab-only" and
            root["campaign"] and len(set(root["nodes"]))==len(root["nodes"])==2 and
            set(root["engines"])=={"TRG32","NeuVector"} and len(set(root["engines"].values()))==2 and
            all(A.HEX.fullmatch(x) for x in root["engines"].values()) and
            all(A.HEX.fullmatch(root[k]) for k in ("conditions_sha256","probe_sha256","cni_sha256"))
            and root["conditions"]["image"]==root["image"] and root["conditions"]["nodes"]==root["nodes"]
            and root["conditions"]["cni_sha256"]==root["cni_sha256"]
            and root["conditions"]["probe_sha256"]==root["probe_sha256"]
            and root["conditions"]["profile"]==H.PROFILE
            and root["backend"]=="C","admission")
    known=set()
    rows=[]
    previous=0
    for pos,pin in zip(positions,root["arms"]):
        ident=pos["id"]
        required={"evidence.json","controller.jsonl","guards.jsonl","http.jsonl"}
        if pos["arm"]=="NeuVector" and pos["stimulus"]=="quarantine":
            required.add("adapter.jsonl")
        require(pin["id"]==ident and set(pin["files"])==required,"order_or_files")
        seen=set()
        def get(name):
            body=old.read_pair(dirs,ident+"/"+name)
            require(name not in seen and sha(body)==pin["files"][name],"pin")
            seen.add(name)
            return body
        row,start,end,identities=arm(get,p,pos,root)
        require(set(pin["files"])==seen and start>previous+EPS and not known.intersection(identities),"reuse")
        previous=end
        known.update(identities)
        row["evidence_sha256"]=pin["files"]["evidence.json"]
        row["http_sha256"]=pin["files"]["http.jsonl"]
        if pair is not None:
            row.update(pair_index_sha256=seal,plan_sha256=root["plan_sha256"])
        rows.append(row)
    return rows,[difference(*rows[i:i+2]) for i in range(0,len(rows),2)]


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for name in ("left","right","seal","dest"):
        parser.add_argument(name)
    parser.add_argument("--aks-root",default=HERE.parents[1]/"trg-3-1-aks")
    parser.add_argument("--pair",type=int,choices=range(1,9))
    opt=parser.parse_args()
    try:
        arms,pairs=replay(opt.left,opt.right,opt.seal,opt.aks_root,pair=opt.pair)
        datasets=[("avant_apres.csv",old.csv_bytes(arms)),("paires.csv",old.csv_bytes(pairs))]
        dest=Path(opt.dest)
        dest.mkdir(mode=0o700,parents=False,exist_ok=False)
        for name,value in datasets:
            with (dest/name).open("xb") as file:file.write(value)
        print(f"verified arms={len(arms)} pairs={len(pairs)}")
    except Exception:
        print("incomplete_or_unverified; no comparison authorized",file=sys.stderr)
        raise SystemExit(3)
