"""Recheck one distinct combined arm or contrast it with two verified HTTP04 arms."""
import argparse
import base64
import json
import re
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
import build as C
import replay as V
from replay import A, B, H, L, P, R, S, EPS, check, decode, lines, pack, sha

def load(source):
    pair=decode(Path(source).read_bytes())
    raw=base64.b64decode(pair["left"],validate=True)
    check(raw==base64.b64decode(pair["right"],validate=True),"copies")
    files=L.archive(raw,pair["sha256"],pair["run"])
    check(decode(files["render.json"])["run"]==pair["run"],"identity")
    return files,pair["sha256"]

def check_policy(obj,space,assessment,workload):
    m,spec=obj["metadata"],obj["spec"]
    check(obj["apiVersion"]=="networking.k8s.io/v1" and obj["kind"]=="NetworkPolicy" and
          m["namespace"]==space and m["name"]==C.POLICY and re.fullmatch("[0-9a-f-]{36}",m["uid"])
          and m["resourceVersion"] and m["labels"]=={
              "trg31.io/target":"target","trg31.io/assessment":assessment,
              "trg31.io/workload":workload,"trg31.io/manager":"controller31"},"policy_identity")
    ref,=m["ownerReferences"]
    check(ref["apiVersion"]=="trust.trustgap.io/v1alpha1" and ref["kind"]=="ArtifactTrustAssessment"
          and ref["controller"] is True and ref["uid"]==assessment and ref["name"]=="assessment","foreign_owner")
    check(set(spec)<=set(("ingress","egress","podSelector","policyTypes")) and
          spec["podSelector"]=={"matchLabels":{"trg31.io/target":"target"}} and
          sorted(spec["policyTypes"])==["Egress","Ingress"] and
          spec.get("ingress",[])==spec.get("egress",[])==[],"different_policy")
    return m["uid"],m["resourceVersion"]

def coverage(files,key,start):
    w=decode(files[key+".window.json"])
    check(w["begin"]+EPS<=start and w["end"]-EPS>=start+80*S,"watch_coverage")
    raw=files[key+".events.jsonl"]
    return [x for x in lines(raw) if x["type"]!="BOOKMARK"] if raw else []

def selected(files,run,start,uid):
    who=decode(files["target.start.json"])
    check(who["uid"]==uid and who["namespace"]=="trg31-hc-a","target")
    for phase in ("initial","before","active","released","after"):
        x=decode(files["selected-"+phase+".json"])
        check(x["uid"]==uid and x["link"]==run and x["rv"] and x["pod_rv"] and
              x["name"]==who["name"] and x["namespace"]==who["namespace"],"selector")
    for x in coverage(files,"selected",start):
        check(x["type"]=="MODIFIED" and x["uid"]==uid and x["link"]==run and
              x["name"]==who["name"] and x["namespace"]==who["namespace"] and
              x["target"]=="target" and x["terminating"] is False and x["rv"],"foreign_pod")

def filters(files,doc,start,first,events,uid):
    # Keep both watches, the initial lists and all events. The only expected
    # changes outside the anchor are this exact ADDED/DELETED pair.
    ns=doc["ns"]
    inventory=files["cni.log"].decode().splitlines()
    scope=dict(inventory=sorted(inventory),namespaces=[ns,doc["sys"]],
               policy_pin=P.hc_coverage(files,doc,start))
    resources={space+"-"+k for space in scope["namespaces"] for k in ("np","hc")}
    if "ciliumnetworkpolicies.cilium.io" in inventory:
        resources.update(space+"-cnp" for space in scope["namespaces"])
    if "ciliumclusterwidenetworkpolicies.cilium.io" in inventory:resources.add("ccnp")
    for key in resources|{"anchors"}:
        initial=decode(files[key+".snapshot.json"])
        check((initial["items"]==[] or key.endswith(("-np","-hc"))) and
              initial["metadata"]["resourceVersion"] and not initial["metadata"].get("continue"),"truncated")
        observed=coverage(files,key,start)
        if key=="anchors":check(observed,"anchors")
        elif key==ns+"-np":actions=observed
        else:check(not observed,"other_filter")
    selected(files,doc["run"],start,uid)
    check([x["type"] for x in actions]==["ADDED","DELETED"],"policy_actions")
    binding=first["Binding"]
    def policy(x):
        return check_policy(x,ns,binding["AssessmentUID"],binding["WorkloadUID"])
    created,deleted=[x["object"] for x in actions]
    live=decode(files["active.np.json"])
    pin=policy(live)
    check(not live["metadata"].get("deletionTimestamp") and policy(created)==pin and
          policy(deleted)[0]==pin[0],"policy_replacement")
    issuer=decode(files["open.json"])
    anchor=decode(files["active.anchor.json"])
    check(anchor["metadata"]["uid"]==issuer["AnchorUID"] and
          anchor["metadata"]["annotations"]["trg31.io/np-uid"]==pin[0],"anchor_pin")
    for i,ev in enumerate(events):
        entry=decode(files["generation-%s.json"%ev["generation"]])
        channel=entry["channel"]
        check(entry["AnchorUID"]==issuer["AnchorUID"] and entry["channelUID"]==issuer["channelUID"] and
              channel["assessmentUID"]==binding["AssessmentUID"] and
              channel["workloadUID"]==binding["WorkloadUID"] and channel["image"]==binding["Image"] and
              channel["generation"]==str(ev["generation"]) and channel["backend"]=="C" and
              channel["state"]==ev["state"] and channel["operational"]=="applied","channel")
        if i==0:check(entry["Anchor"]==anchor["data"]["record"],"different_anchor")
    a,b=[decode(files[k+".window.json"]) for k in ("active","released")]
    check(decode(files["revoked.json"])<=a["begin"]<=a["end"]<decode(files["trusted.json"])
          <=b["begin"]<=b["end"]<start+80*S and b["absent"] is True,"policy_window")
    return sha(pack(dict(resources=sorted(resources),**scope)))

def config(files,doc):
    check(doc["position"]["arm"]=="TRG32" and doc["contrast"]["treatment"]==C.TREATMENT,"wrong_arm")
    c=decode(files["task-probe.json"])["config"]
    scope=decode(files["scope.json"])
    check(c["ClusterUID"]==scope["TRG32_CLUSTER_UID"] and c["Image"]==doc["leaf"] and
          c["JournalName"]==doc["run"] and c["JournalNamespace"]==doc["sys"] and
          c["JournalUID"]==scope["TRG32_JOURNAL_UID"] and scope["TRG32_NV_ENGINE"]=="TRG32" and
          c["PublicKeyB64"]==scope["TRG32_PUBLIC_KEY_B64"] and c["SourceKeyB64"]==scope["TRG32_SOURCE_KEY_B64"],"keys")
    for role,expected in (("source",L.SIGNER),("control",C.IMAGE)):
        a,b=[decode(files[role+"."+stage+".json"]) for stage in ("start","id")]
        check(a["uid"]==b["uid"] and a["container"]["containerID"]==b["container"]["containerID"]
              and all(x["container"]["imageID"].split("@")[-1]==expected and
                      x["container"]["restartCount"]==0 for x in (a,b)),"controller_identity")
    return c

def read_combined(source,aks):
    files,digest=load(source)
    state=decode(files["status.json"])
    check(state["stage"]=="collected" and state["exit"]==0 and state["scope"] is True,"capture")
    doc=decode(files["render.json"])
    cfg=config(files,doc)
    mode=doc["contrast"]["observer"]
    rebuilt=C.render(doc["run"],doc["nodes"],doc["leaf"].split("/",1)[0],doc["campaign"],mode)
    check(files["render.json"]==rebuilt["case.json"] and
          cfg["Backend"]=="C","render_drift")
    pos=doc["position"]
    enabled=True
    start=decode(files["start.json"])
    clocks,_=L.clock_logs(files,doc["run"])
    roster=V.qualify(files,doc,cfg,clocks)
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
    cni=filters(files,doc,start,first,events,target["uid"])
    nv=V.observer(files,doc,cfg,start,logs,members,cni)
    detail=V.activate(logs["target"],target,files,proofs,start,events,enabled)
    p2=R.reader(aks)
    out=R.http(p2,beams,pos,start,members,events)
    samples,scope=L.check_processes(files,start,"contribution")
    R.old.cost_scope(scope,"contribution","C",None)
    metrics=R.old.costs(samples,start,"contribution",scope)
    out.update(target_and_controller_cpu_ns=metrics["total_cpu_ns"],
               target_and_controller_peak_rss_bytes=metrics["peak_sum_rss_bytes"])
    V.outcomes(out,beams,events,detail,enabled,{x["request_id"] for x in logs["target"] if x["event"]=="rx"},p2)
    out.update(id=doc["contrast"]["id"],arm=doc["contrast"]["treatment"],raw_sha256=digest,
               observer=mode,counted=False,script_sha256=doc["contrast"]["script_sha256"])
    out.update(policy_observed=True,policy_removed=True,controller_digest=C.IMAGE,
               packet_attribution="INCONCLUSIVE",kernel_drop_observed=(out["drop_delta"] or 0)>0)
    if out["network_contract"]=="PASS" and out["post_activation_stable_lo_ns"] is not None and \
            out["after_activation_delivered"]==0 and out["deny_samples"]>0:
        # A combined network observation is possible even when the network
        # policy drops the packet before the local hook. Do not assign cause.
        out["combined_network"]="PASS"
    else:
        out["combined_network"]="FAIL" if out["verdict"]=="FAIL" else "INCONCLUSIVE"
    ids={v[k] for v in members.values() for k in ("uid","container")}
    ids.update([first["Binding"]["WorkloadUID"],first["Binding"]["AssessmentUID"],
                cfg["JournalUID"],root["source_key"],root["decision_key"]])
    check(len(ids)==11,"overlap")
    context=shared(doc,clocks,cfg,nv,cni,roster)
    return dict(row=out,ids=ids,common=context,start=start)

def shared(doc,clocks,cfg,nv,cni,roster):
    p=doc["position"]
    return sha(pack([doc["campaign"].removesuffix("-c") if doc["contrast"]["study"]==C.STUDY else doc["campaign"],
                     doc["leaf"],doc["nodes"],[x["boot"] for x in clocks],
                     doc["source"]["spec"]["containers"][0]["image"],cfg["ClusterUID"],cfg["NamespaceUID"],
                     doc["contrast"]["observer"],nv,cni,roster,H.PROFILE,
                     [p[k] for k in ("pair","source","placement","target_node","client_node","witness_node")]]))

def reference(source,aks):
    accepted=V.replay_arm(source,aks)
    files,digest=load(source)
    check(digest==accepted["row"]["raw_sha256"],"changed")
    doc,cfg=L.clock_config(files)
    clocks,_=L.clock_logs(files,doc["run"])
    start=accepted["start"]
    cni=P.filters(files,doc,start)
    _,members,logs,_=L.derive_http(files,doc,clocks)
    nv=V.observer(files,doc,cfg,start,logs,members,cni)
    for role,expected in (("source",L.SIGNER),("control",L.CONTROL)):
        a,b=[decode(files[role+"."+stage+".json"]) for stage in ("start","id")]
        check(a["uid"]==b["uid"] and a["container"]["containerID"]==b["container"]["containerID"]
              and all(x["container"]["imageID"].split("@")[-1]==expected and
                      x["container"]["restartCount"]==0 for x in (a,b)),"controller_identity")
    accepted["common"]=shared(doc,clocks,cfg,nv,cni,V.qualify(files,doc,cfg,clocks))
    return accepted

def compare(a,b,c):
    first=V.contrast(a,b)
    check(a["common"]==b["common"]==c["common"] and
          not c["ids"].intersection(a["ids"]|b["ids"]) and
          all(abs(c["start"]-r["start"])>80*S+EPS for r in (a,b)),"not_comparable")
    rows={x["row"]["arm"]:x["row"] for x in (a,b,c)}
    check(set(rows)=={"no-filter","ebpf",C.TREATMENT},"arm")
    ok=rows["no-filter"]["verdict"]=="PASS"
    def diff(key):
        return c["row"]["target_during_ok"]-rows[key]["target_during_ok"]
    return dict(study=C.STUDY,counted=False,arms=first["arms"]+[c["row"]],
                common_sha256=c["common"],base_contrast=first["observed_contrast"],
                reference_usable=ok,combined_minus_reference_ok=diff("no-filter"),
                combined_minus_ebpf_ok=diff("ebpf"),packet_attribution="INCONCLUSIVE")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--aks",type=Path,required=True)
    p.add_argument("dual",type=Path,nargs="+")
    opt=p.parse_args()
    try:
        check(len(opt.dual) in (1,3),"inputs")
        c=read_combined(opt.dual[-1],opt.aks)
        if len(opt.dual)==1:
            doc=dict(single_arm_verified=True,counted=False)
        else:
            doc=compare(reference(opt.dual[0],opt.aks),reference(opt.dual[1],opt.aks),c)
        print(json.dumps(doc,sort_keys=True))
    except Exception as e:
        cause=str(e) if isinstance(e,ValueError) and re.fullmatch("[a-z_]{1,60}",str(e)) else type(e).__name__
        print(json.dumps(dict(verified=False,cause=cause)))
        return 3
    return 0

if __name__=="__main__":sys.exit(main())
