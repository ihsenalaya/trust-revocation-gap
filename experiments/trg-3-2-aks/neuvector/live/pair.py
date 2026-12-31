"""Read the two independently fetched private archives per arm. Aggregate-only stdout."""
import sys
import argparse
import base64
import json
from pathlib import Path
import types
import re
sys.path.insert(0,str(Path(__file__).resolve().parent))
import read_live as L
from read_live import A,R,H,S,EPS,decode,pack,sha,check,lines
readiness=types.ModuleType("scoped_readiness")
readiness.__file__=str(L.HERE.parent/"readiness.py")
exec(compile(L.bridge.content()["readiness.py"],"scoped_readiness","exec"),readiness.__dict__)
# DNS and namespace are the only two changes in the pinned staged bundle.
R.readiness=readiness

def snapshot(files,name,cfg):
    get=lambda item:decode(files[name+"/"+item+".json"])
    pods=get("pods")["items"]
    users=lambda app:[x for x in pods if x["metadata"]["labels"]["app"]==app]
    return dict(cluster_uid=cfg["ClusterUID"],utc_ns=get("utc"),daemonset=get("ds"),
                service=get("svc"),slices=get("slices")["items"],controllers=users(readiness.CONTROL),
                enforcers=users(readiness.ENFORCER))

HC_SPEC={"podSelector":{"matchLabels":{"trg.campaign/id":"trg31-hc"}},"policyTypes":["Ingress","Egress"]}
POD_FIELDS=("source","control","client","witness","proof","timer0","timer1","reader","cost0","cost1")

def hc_pin(snapshot,space):
    check(not snapshot.get("metadata",{}).get("continue"),"truncated_list")
    if snapshot["items"]==[]:return []
    check(len(snapshot["items"])==1,"additional_policy")
    policy=snapshot["items"][0]
    m=policy["metadata"]
    check(m["namespace"]==space and m["name"]=="hc-deny" and not m.get("deletionTimestamp") and
          re.fullmatch("[0-9a-f-]{36}",m["uid"]) and re.fullmatch("[a-zA-Z0-9._-]+",m["resourceVersion"])
          and policy["spec"]==HC_SPEC,"foreign_policy")
    return [dict(uid=m["uid"],rv=m["resourceVersion"],spec=policy["spec"])]

def hc_coverage(files,doc,start):
    spaces=(doc["ns"],doc["sys"])
    check(spaces==("trg31-hc-a","trg31-hc-u"),"policy_scope")
    check(files["cni-end.log"].rstrip(b"\n")==files["cni.log"].rstrip(b"\n"),"cni_changed")
    load=lambda f:decode(files[f+".json"])
    links={}
    deployment,=[x for x in doc["setup"] if x["kind"]=="Deployment"]
    check(deployment["metadata"]["namespace"]==spaces[0] and deployment["metadata"]["name"]=="target","deployment")
    for role in (*POD_FIELDS,"target"):
        space=spaces[role!="target"]
        template=deployment["spec"]["template"] if role=="target" else doc[role]
        labels=template["metadata"]["labels"]
        check(labels["trg32.io/link"]==doc["run"] and labels.get("trg.campaign/id")!="trg31-hc","render_selected")
        pod=load(role+".start")
        for item in (pod,load(role+".id")):
            check(item["role"]==role and item["uid"]==pod["uid"] and item["namespace"]==space and
                  item["name"]==pod["name"] and item["campaign_label"]!="trg31-hc" and
                  (item["name"].startswith("target-") if role=="target" else
                   item["name"]==template["metadata"]["name"]==doc["run"]+"-"+role),"live_selected")
        check(pod["uid"] and pod["uid"] not in links,"pod_duplicate")
        links[pod["uid"]]=pod["name"]
    stages=("initial","before","after")
    t=[load(stage+"/utc") for stage in stages]
    check(t[0]<t[1] and t[1]+EPS<=start and t[2]-EPS>=start+80*S,"inventory_time")
    result={}
    for space in spaces:
        pin=hc_pin(load(space+"-np.snapshot"),space)
        for stage in stages:
            key=stage+"/"+space
            check(load(key+".pin")==pin==hc_pin(load(key),space),"policy_changed")
        result[space]=pin
        h=load(space+"-hc.snapshot")
        check(not h["metadata"].get("continue") and all(x["uid"] not in links and x["name"] not in links.values()
             and x["link"]!=doc["run"] and not x["name"].startswith(("target-",doc["run"]+"-"))
             for x in h["items"]),"selected_pod")
    return result

def filters(files,doc,start):
    a=files["cni.log"].decode().splitlines()
    resources=set()
    for ns in (doc["ns"],doc["sys"]):
        resources.add(ns+"-np")
        if "ciliumnetworkpolicies.cilium.io" in a: resources.add(ns+"-cnp")
    if "ciliumclusterwidenetworkpolicies.cilium.io" in a:resources.add("ccnp")
    scope=dict(inventory=sorted(a),namespaces=[doc["ns"],doc["sys"]])
    guarded=doc.get("policy_scope")=="hc-deny-v1"
    if guarded:
        scope["policy_pin"]=hc_coverage(files,doc,start)
        resources.update(s+"-hc" for s in scope["namespaces"])
    else:
        check("policy_scope" not in doc and "cni-end.log" not in files,"unknown_policy_scope")
    for key in resources|{"anchors"}:
        w=decode(files[key+".window.json"])
        initial=decode(files[key+".snapshot.json"])
        check((initial["items"]==[] or (guarded and key.endswith(("-np","-hc")))) and
              initial["metadata"]["resourceVersion"] and not initial["metadata"].get("continue") and
              w["begin"]+EPS<=start and w["end"]-EPS>=start+80*S,"watch_coverage")
        raw=files[key+".events.jsonl"]
        if key=="anchors":
            check(raw,"empty_anchor_log")
            continue
        if raw:
            check(all(x["type"]=="BOOKMARK" for x in lines(raw)),"concurrent_filter_or_error")
    return sha(pack(dict(resources=sorted(resources),**scope)))

def actuator(files,logs,doc,members,start,cni):
    nv=lines(files["nv-watch.jsonl"])
    trg=doc["position"]["arm"]=="TRG32"
    name="sample" if trg else "unfiltered"
    control=doc["position"]["stimulus"]=="control"
    target=members["target"]
    entries=logs["target"]
    records=[x for x in entries if x["event"]==name]
    check(len(records)==len(nv)==161,"actuator_coverage")
    active={}
    last=0
    for x in entries:
        if x["event"]!="apply":continue
        env=x["envelope"]
        generation=x["generation"]
        check(trg and generation>last and env["TargetUID"]==target["uid"] and
              env["ContainerID"]=="containerd://"+target["container"] and
              x["received_ns"]<=x["active_lo_ns"]<=x["active_hi_ns"]<=x["lo_ns"],"handoff")
        d=decode(files["generation-%d.json"%generation])
        check(d["UID"]==env["UID"] and d["Data"]==env["Data"] and d["Anchor"]==env["Anchor"] and
              d["RV"]==env["RV"]==env["Again"] and d["AnchorUID"]==env["AnchorUID"] and
              x["group"]>1 and x["state"]==decode(env["Data"]["record"])["State"],"binding")
        last=generation
        active[generation]=x
    check((len(active)>0)==trg and (not trg or len({v["group"] for v in active.values()})==1),"link")
    result=[]
    prev={}
    for i,(a,n) in enumerate(zip(records,nv)):
        slot=start+i*S//2
        check(a["seq"]==n["seq"]==i and abs(a["utc_ns"]-slot)<=100000000 and n["uid"]==target["uid"] and
              n["sandbox"]==nv[0]["sandbox"] and
              abs(n["before"]-slot)<=100000000 and n["before"]<=n["after"]<=slot+S//2,"observer_gap")
        deny=False
        if trg:
            selected=active[a["generation"]]
            deny=selected["state"]=="REVOKED"
            check(a["linked"] and a["lo_ns"]>=selected["active_hi_ns"] and
                  (deny or a["boot_ns"]<selected["deadline_boot_ns"]),"unexpected_expiry")
            for j in range(2):
                for key in ("Drops","Pass","Syn","Payload","Other"):
                    value=a["counts"][j][key]
                    check(value>=prev.get((j,key),0),"counter_loss")
                    prev[j,key]=value
        else:check(a["no_local_actuator"] is True,"extra_guard")
        nv_active=n["state"]=="quarantined"
        check(trg or not deny,"actuator")
        if trg:check(not n["requested"] and not nv_active,"foreign_quarantine")
        if control:check(not deny and not nv_active and not n["requested"],"untreated_filter")
        result.append(dict(seq=i,uid=target["uid"],cluster_cni_sha256=cni,utc_ns=a["utc_ns"] if trg else n["before"],
            trg_linked=trg,trg_deny=deny,nv_quarantine=nv_active,other_deny_uids=[],witness_deny_uids=[],lost=0))
    return result

def consolidate(rows):
    return b"".join(pack(x)+b"\n" for x in rows)

def reconcile(files,aks):
    status=decode(files["status.json"])
    check(status["stage"]=="collected" and status["exit"]==0 and status["scope"],"capture")
    doc,cfg=L.clock_config(files)
    pos=doc["position"]
    run=doc["run"]
    start=decode(files["start.json"])
    cni=filters(files,doc,start)
    clocks,exchanges=L.clock_logs(files,run)
    beams,members,logs,obs=L.derive_http(files,doc,clocks)
    controller,proofs=L.controllers(files,cfg)
    records={decode(p["record"])["Generation"]:p for p in proofs}
    for x in logs["target"]:
        if x["event"]=="apply":
            p=records[x["generation"]]
            check(x["envelope"]["Data"]==dict(record=p["record"],signature=p["signature"]) and
                  p["anchor"]==x["envelope"]["Anchor"] and p["journal_rv"]==x["envelope"]["RV"],"unknown_handoff")
    samples,scope=L.check_processes(files,start,pos["arm"])
    snap=[snapshot(files,key,cfg) for key in ("before","after")]
    decisions=actuator(files,logs,doc,members,start,cni)
    target=decode(files["bridge-probe/read-5.json"])
    owner={name:decode(files["bridge-probe/read-%d.json"%i]) for i,name in enumerate(("assessment","deployment","replicaset"),2)}
    conditions=dict(profile=H.PROFILE,nodes=doc["nodes"],image=doc["leaf"],cni_sha256=cni,
                    probe_sha256=L.IMAGE.split(":")[1],control_sha256=L.CONTROL.split(":")[1],
                    boots=[c["boot"] for c in clocks],nv_images=L.NVD)
    engines={"TRG32":logs["target"][0]["elf"],"NeuVector":L.NVD["enforcer"].split(":")[1]}
    check(engines["TRG32"]=="e793455470ec6a8baab2a9a54322e0d431ffba1bd43eab77895c138e4596b2cd","elf")
    root=dict(conditions=conditions,conditions_sha256=sha(pack(conditions)),engines=engines,source_key=cfg["SourceKeyB64"],
              decision_key=cfg["PublicKeyB64"],cluster_uid=cfg["ClusterUID"],namespace_uid=cfg["NamespaceUID"],
              campaign=doc["campaign"],backend="C",**{k:conditions[k] for k in ("nodes","image","probe_sha256","cni_sha256","nv_images")})
    data=dict(id=run,config=cfg,start_ns=start,campaign=doc["campaign"],engine_sha256=engines[pos["arm"]],
        conditions=conditions,probe_sha256=root["probe_sha256"],scope_sha256=A.scope_hash(cfg),exclusive=True,
        stimulus_utc_ns=decode(files["revoked.json"]),release_utc_ns=decode(files["trusted.json"]),readiness=snap,
        cost_scope=scope,resources=samples,clocks=clocks,exchanges=exchanges,proofs=proofs,members=members,
        target_pod=target,owner=owner,observations=obs)
    projected={"controller.jsonl":controller,"evidence.json":pack(data),"http.jsonl":consolidate(beams),
               "guards.jsonl":consolidate(decisions)}
    if pos["arm"]=="NeuVector" and pos["stimulus"]=="quarantine":
        projected["adapter.jsonl"]=consolidate(r["event"] for name in ("withdraw","restore") for r in lines(files["bridge-"+name+"/relay.jsonl"]))
    row,begin,end,identities=R.arm(projected.__getitem__,R.reader(aks),pos,root)
    row["projection_sha256"]=sha(pack({k:sha(v) for k,v in projected.items()}))
    check(doc["phase"] in ("qualification","comparison"),"phase")
    return dict(row=row,start=begin,end=end,identities=identities,root=root,phase=doc["phase"])

def read(doc,aks):
    a=base64.b64decode(doc["left"],validate=True)
    b=base64.b64decode(doc["right"],validate=True)
    check(a==b,"copies")
    files=L.archive(a,doc["sha256"],doc["run"])
    res=reconcile(files,aks)
    check(res["row"]["id"]==doc["run"],"run")
    res["row"]["raw_sha256"]=doc["sha256"]
    return res

def replay(doc,aks):
    x,y=[read(v,aks) for v in doc["arms"]]
    check(x["phase"]==y["phase"] and x["end"]+EPS<y["start"] and
        not x["identities"].intersection(y["identities"]),"overlap")
    for key in ("cluster_uid","namespace_uid","campaign","conditions_sha256","engines"):
        check(x["root"][key]==y["root"][key],"different_conditions")
    check(x["root"]["source_key"]!=y["root"]["source_key"] and
          x["root"]["decision_key"]!=y["root"]["decision_key"],"key_reuse")
    return dict(phase=x["phase"],count_towards_pairs=x["phase"]=="comparison",
        arms=[x["row"],y["row"]],difference=R.difference(x["row"],y["row"]),plan_sha256=sha(pack(H.plan())))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks",type=Path,required=True)
    p.add_argument("--single",action="store_true")
    o=p.parse_args()
    try:
        data=decode(sys.stdin.buffer.read())
        if o.single:
            r=read(data,o.aks)
            print(json.dumps(dict(phase=r["phase"],pair=False,status="checked_single_arm")))
        else:print(json.dumps(replay(data,o.aks),sort_keys=True))
    except Exception as e:
        reason=str(e) if isinstance(e,ValueError) and re.fullmatch("[a-zA-Z0-9_]{1,60}",str(e)) else type(e).__name__
        print(json.dumps(dict(qualified=False,reason=reason)));raise SystemExit(3)
