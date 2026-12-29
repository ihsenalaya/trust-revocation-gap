"""Independent counter-analysis of the P2 publication. Public inputs only. No cluster calls."""
import argparse
import collections as co
import csv
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import statistics
import zipfile

P25="6ed8630c9a40a1ca07262ecc1c6b18ab6648259856c8602fadd9444b94392831"
P30="2c8fd2330a2f4a0aad526848db53b0450dd710ad86d227c25d388cc36c38f926"
AGENT="1c74d06a0214bb81b427a4b1f975834664348aad8519b0a1b070b90a0db6fee7"
CODE="796b068f7323cc06455b6a17346aa0790b81ef3a"
N=10**9


def need(x):
    if not x:
        raise ValueError("non-concordant P2 evidence")


def digest(path):
    h=sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            h.update(chunk)
    return h.hexdigest()


def verified(base,name,pin,paths):
    f=base/name
    need(digest(f)==pin)
    entries={p:h for h,p in (s.split("  ",1) for s in f.read_text().splitlines())}
    for path in paths:
        d=base/path
        need(d.resolve()==d and d.is_relative_to(base) and digest(d)==entries[path])


def inputs(r,b):
    verified(r/"p2","PINS.sha256",P30,["history/"+p+".csv" for p in ("counts","intervals","trials")])
    archive="reference/controle-trg-kind-cilium-24.zip"
    config="phase/acquisition/protocol.yaml"
    verified(b,"SHA256SUMS",P25,[archive,config,"analyse/flux/replay.py","analyse/liaison/verifier.py",
             "analyse/export25.py","analyse/liaison/projeter.py","analyse/incident.py","analyse/segments25.py",
             "checks/incident-27-index.json","checks/incident-27.json",
             *["export/acquisition/"+p for p in ("observations/attempts.jsonl","observations/plan.jsonl",
                                               "journal.json","sessions.json")]])
    cfg=json.loads((b/config).read_bytes())
    need(cfg["code"]==CODE and cfg["version"]=="2.5-kind")
    with zipfile.ZipFile(b/archive) as z:
        data=z.read("phase/acquisition/continuation/src/p2_evidence.py")
        need(sha256(data).hexdigest()==cfg["inputs"]["src/p2_evidence.py"])
        need(('AGENT = "quay.io/cilium/cilium:v1.20.6@sha256:'+AGENT+'"').encode() in data.splitlines())


def module(file):
    spec=importlib.util.spec_from_file_location(file.stem,file)
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def csv_rows(file):
    with file.open() as f:
        return list(csv.DictReader(f))


def write(path,rows):
    with path.open("x") as f:
        out=csv.DictWriter(f,fieldnames=rows[0].keys(),lineterminator="\n")
        out.writeheader()
        out.writerows(rows)


def span(row):
    return row["start_ns"],row["end_ns"]


def start(p):
    t,r=p["start_utc_ns"],p["utc_resolution_ns"]
    return t-r,t+r


def end(p):
    t,r=p["end_utc_ns"],p["utc_resolution_ns"]
    return t-r,t+r


def relative(t,origin):
    need(t[0]<=t[1] and origin[0]<=origin[1])
    return t[0]-origin[1],t[1]-origin[0]


def matched(e,ids,by_port,drop):
    origin,dest=ids["client"],ids["target"]
    if (e["ambiguous"] is not False or e["node"]!=dest["node"] or e["protocol"]!="TCP"
            or e["source_uid"]!=origin["uid"] or e["dest_uid"]!=dest["uid"]
            or e["source_ip"]!=origin["ip"] or e["dest_ip"]!=dest["ip"] or e["dest_port"]!=8080
            or e["endpoint_explicit"] is not True):
        return None
    if drop and not (e["verdict"]=="DROPPED" and e["direction"]=="INGRESS" and
            e["reason"]=="POLICY_DENIED" and e["conflicting_direction"] is False):
        return None
    if not drop and e["verdict"]!="FORWARDED":
        return None
    probes=[p for p in by_port.get(e["source_port"],()) if
            start(p)[1]<=e["time_ns"]<=end(p)[0] and
            (p["status"] in ("REFUSED","TIMEOUT") if drop else p["status"]=="OK")]
    return probes[0] if len(probes)==1 else None


def identity_windows(a):
    rows=a["liaison"]["samples"]
    base=rows[0]["endpoint"]
    stable={s["identity"] for s in a["realizations"]}
    need(len(stable)==1)
    new=next(iter(stable))
    old=base["identity"]
    need(old!=new and rows[0]["end_ns"]<a["t0"][0] and base["spec"]==base["realized"])
    active=[r for r in rows if r["start_ns"]>=a["policy"]["creation_ns"][1]
            and r["end_ns"]<=a["deletion"]["start_ns"]]
    stale=[r for r in active if r["endpoint"]["identity"]==old]
    changed=[r for r in active if r["endpoint"]["identity"]==new]
    need(stale and changed and active==stale+changed)
    need(all(r["endpoint"]["endpoint"]==base["endpoint"] and
             r["repository"]["revision"]==r["endpoint"]["revision"] and
             r["pod"]["selected"] and len(r["policy_list"]["items"])==1 and
             r["policy_list"]["items"][0]["uid"]==a["policy"]["uid"] and
             len(r["repository"]["rules"])==2 and all(dict(rule["origins"])["uid"]==a["policy"]["uid"]
             for rule in r["repository"]["rules"]) for r in active))
    ep=lambda row:row["endpoint"]
    need(all(ep(s)["spec"]!=ep(s)["realized"] and not ep(s)["ready"] and not ep(s)["both"] for s in stale))
    need(all(ep(s)["spec"]==ep(s)["realized"] and ep(s)["ready"] and ep(s)["both"] for s in changed))
    return dict(base=base,old=old,new=new,stale=stale,changed=changed,active=active)


def audit(a,res,previous,known,f):
    lo,hi=a["t0"]
    policy=a["policy"]
    api=policy["creation_ns"]
    label=policy["label_ns"]
    d=span(a["deletion"])
    slot=dict(trial=a["trial"],block=(a["trial"]-1)//4+1,placement=res["placement"])
    rel=slot.copy()
    def mark(name,pair,ref=None):
        value=relative(pair,ref or (lo,hi))
        rel[name+"_lo_ns"],rel[name+"_hi_ns"]=value
        if name in previous:
            need(previous[name]==value)
        return value
    source=a["source"]
    committed=source["revoke"]["committed_ns"]
    mark("published_commit",(committed,committed))
    mark("revoked_read",span(source["after"]))
    mark("decision",(policy["decision_ns"],)*2)
    mark("label",label)
    mark("creation",api)
    mark("publish_to_creation",api,(committed,committed))
    state=identity_windows(a)
    stale,changed=state["stale"],state["changed"]
    old,new=state["old"],state["new"]
    mark("first_imported",span(stale[0]))
    mark("last_old_mismatch",span(stale[-1]))
    mark("first_ep_identity_changed",span(changed[0]))
    mark("first_equal_new",span(changed[0]))
    mark("identity_outer",(stale[-1]["start_ns"],changed[0]["end_ns"]))
    mark("import_outer",(api[0],stale[0]["end_ns"]))
    mark("first_qualified",span(a["realizations"][0]))
    target=sorted([p for p in a["probes"] if p["flow"]=="target"],key=lambda p:p["seq"])
    probes={p["event_id"]:p for p in a["probes"]}
    ports=set()
    unseen=set()
    by_port=co.defaultdict(list)
    for p in target:
        if p["source_port"] not in ports:
            unseen.add(p["event_id"])
        ports.add(p["source_port"])
        if start(p)[0]>hi and end(p)[1]<=lo+60*N:
            by_port[p["source_port"]].append(p)
    after=[p for p in target if start(p)[0]>api[1] and end(p)[1]<=lo+60*N]
    ok=[p for p in after if f.success(p)]
    lost=[p for p in after if f.lost(p)]
    need(ok and lost and after==ok+lost)
    need(int(known["ok_post"])==len(ok) and int(known["after_creation"])==len(after))
    last=ok[-1]
    first=lost[0]
    need(last["seq"]+1==first["seq"])
    success=mark("last_ok_from_api",end(last),api)
    mark("last_start_from_api",start(last),api)
    mark("last_response_from_commit",end(last),(committed,committed))
    mark("last_ok",end(last))
    mark("patch_to_creation",api,label)
    mark("last_ok_from_patch",end(last),label)
    mark("last_ok_after_stale",end(last),span(stale[-1]))
    mark("creation_to_first_observed_import",span(stale[0]),api)
    mark("first_timeout_start",start(first))
    mark("first_http_failure",end(first))
    mark("fifth_http_failure",end(lost[4]))
    need(success[0]>0 and end(last)[1]<start(first)[0])
    drops=[]
    forwarded=co.defaultdict(list)
    raw=co.Counter()
    for e in a["events"]:
        if not hi<e["time_ns"]<=lo+60*N:
            continue
        drop=e["verdict"]=="DROPPED"
        p=matched(e,a["identities"],by_port,drop)
        if drop:
            raw["drop"]+=1
            if p is not None:
                drops.append((e["time_ns"],e["event_id"],p["event_id"],e["identity"],e["endpoint"]))
        elif p and e["identity"]==old and e["endpoint"]==state["base"]["endpoint"]:
            forwarded[p["event_id"]].append(e)
    drops.sort()
    rejected=drops[0]
    packet=rejected[0]
    need(rejected[2]==first["event_id"] and rejected[3]==new and rejected[4]==state["base"]["endpoint"])
    need(len(drops)==int(known["compatible"]) and raw["drop"]==int(known["drops"]))
    admitted=res["paired_denials"]
    need(all(x["event"]!=rejected[1] for x in admitted))
    mark("compatible_drop",(packet,packet))
    mark("from_patch_drop",(packet,packet),label)
    mark("compatible_drop_from_api",(packet,packet),api)
    mark("service_outer_from_api",(start(last)[0],packet),api)
    mark("response_to_drop",(packet,packet),end(last))
    mark("response_to_drop_guard",(packet-5_000_000,packet+5_000_000),end(last))
    mark("last_exchange_span",(packet,packet),start(last))
    mark("last_old_to_drop",(packet,packet),span(stale[-1]))
    mark("post_import_success",end(last),span(stale[0]))
    mark("packet_to_next_snapshot",span(changed[0]),(packet,packet))
    first_attributed=min(x["time_ns"] for x in admitted)
    mark("attributed_drop",(first_attributed,)*2)
    mark("attribution_gap",(first_attributed,)*2,(packet,packet))
    first_probe=min((probes[p["probe"]] for p in admitted), key=lambda x:x["seq"])
    mark("first_attributed_http",end(first_probe))
    mark("fifth_attributed_drop",(res["attribution"]["pairs"][-1]["time_ns"],)*2)
    mark("fifth_attributed_http",end(probes[res["attribution"]["pairs"][-1]["probe"]]))
    index={x["event_id"]:x["index"] for x in a["liaison"]["packets"]}
    read=max(a["samples"][index[x["event"]]]["hubble_end_ns"] for x in res["attribution"]["pairs"])
    right=max(x["brackets_ns"][1][1] for x in res["attribution"]["pairs"])
    mark("series_inputs_end",(max(read,right),)*2)
    mark("withdrawal",d)
    restored=[p for p in target if start(p)[0]>d[1] and end(p)[1]<=d[0]+15*N and f.success(p)]
    mark("target_first_return",end(restored[0]))
    mark("first_return_from_withdrawal",end(restored[0]),d)
    mark("fifth_return_target",end(probes[res["recovery"]["target"]["probes"][-1]]))
    mark("watch_join",(a["segments25"]["join"],)*2)
    for k in ("native_verdict_outer","full_inputs_outer"):
        rel[k+"_lo_ns"],rel[k+"_hi_ns"]=previous[k]
    post=[p for p in ok if start(p)[0]>stale[0]["end_ns"]]
    novel=[p for p in post if p["event_id"] in unseen]
    observed=[p for p in novel if p["event_id"] in forwarded]
    need(len(observed)==int(known["ok_stale_new_port_forward_old_id"]))
    dirs=co.Counter(e["direction"] for p in observed for e in forwarded[p["event_id"]])
    seen_last=forwarded[last["event_id"]]
    no=co.Counter(x[2] for x in drops)
    meta=dict(**slot,old_samples=len(stale),active_samples=len(state["active"]),
        desired_equals_prior=sum(s["endpoint"]["spec"]==state["base"]["realized"] for s in stale),
        desired_equals_new=sum(s["endpoint"]["spec"]==changed[0]["endpoint"]["realized"] for s in stale),
        old_revision_differs=sum(s["endpoint"]["revision"]!=state["base"]["revision"] for s in stale),
        disabled=sum(s["endpoint"]["disabled"] for s in stale),
        new_cep_mismatch=sum(s["cep"]["identity"]!=new for s in changed),
        ok_after_api=len(ok),all_after_api=len(after),ok_after_import=len(post),new_ports=len(novel),
        forward_on_new_port=len(observed),ingress_forward=dirs["INGRESS"],egress_forward=dirs["EGRESS"],
        other_forward=sum(dirs.values())-dirs["EGRESS"]-dirs["INGRESS"],
        last_new_port=int(last["event_id"] in unseen),last_old_forward=len(seen_last),
        last_old_ingress=int(any(e["direction"]=="INGRESS" for e in seen_last)),
        after_last_old=sum(start(p)[0]>stale[-1]["end_ns"] for p in ok),
        http_after_first_loss=len([p for p in ok if start(p)[0]>end(first)[1]]),
        drop=raw["drop"],compatible=len(drops),compatible_probes=len(no),
        probes_multiple_packets=sum(v>1 for v in no.values()),first_drop_attributed=0,
        accepted_probes=len(admitted),old_sample_before_drop=int(stale[-1]["end_ns"]<packet),
        drop_before_new_sample=int(packet<changed[0]["start_ns"]),
        drop_after_new_sample=int(packet>changed[0]["end_ns"]),
        last_response_inside_new_sample=int(changed[0]["start_ns"]<=end(last)[0]<=end(last)[1]<=changed[0]["end_ns"]),
        import_then_last_then_drop=int(stale[-1]["end_ns"]<start(last)[0]<end(last)[1]<packet-5_000_000),
        last_forward_original_port=int(all(e["source_port"]==last["source_port"] for e in seen_last) and bool(seen_last)),
        after_drop_eligible=int(packet<a["realizations"][0]["start_ns"]))
    return rel,meta


def verify_agent(record):
    need(record["configmap"]["identity-management-mode"]=="agent")
    need({x["role"] for x in record["agents"]}=={"worker","worker2","control-plane"} and len(record["agents"])==3)
    for row in record["agents"]:
        conf=row["config"]
        need(row["exit"]==0 and row["image_id"]=="sha256:"+AGENT and
             conf["CiliumIdentityMaxJitter"]==30*N and conf["IdentityChangeGracePeriod"]==5*N
             and conf["EnableK8sNetworkPolicy"] is True and conf["EnablePolicy"]=="default")


def summary(rows):
    result=[]
    keys=[key[:-6] for key in rows[0] if key.endswith("_lo_ns")]
    for k in keys:
        for group in ("all","intra","inter",*[str(i) for i in range(1,11)]):
            part=[r for r in rows if group in ("all",r["placement"],str(r["block"]))]
            lows=[r[k+"_lo_ns"] for r in part]
            highs=[r[k+"_hi_ns"] for r in part]
            result.append(dict(group=group,metric=k,n=len(part),min_s=min(lows)/N,
                        median_low_s=statistics.median(lows)/N,median_high_s=statistics.median(highs)/N,
                        max_s=max(highs)/N))
    return result


def run(r,b,out,agent):
    r,b=r.resolve(),b.resolve()
    inputs(r,b)
    verify_agent(json.loads(agent.read_bytes()))
    f=module(b/"analyse/flux/replay.py")
    segment=module(b/"analyse/segments25.py")
    base=b/"export/acquisition"
    f.local_module("incident.py").audit(base)
    src=base/"observations"
    results,status,missing=f.summarize(src)
    need(not missing and status["main"]["completed"]==40 and status["private_matches"]==43)
    hist=r/"p2/history"
    timeline=co.defaultdict(dict)
    for x in csv_rows(hist/"intervals.csv"):
        timeline[x["id"]][x["metric"]]=(int(x["lo_ns"]),int(x["hi_ns"]))
    counts={x["id"]:x for x in csv_rows(hist/"counts.csv")}
    trials=csv_rows(hist/"trials.csv")
    ledger=json.loads((base/"journal.json").read_bytes())["attempts"]
    windows,correlations,controls=[],[],[]
    n=0
    for a,res,decl,tr in zip(f.records(src/"attempts.jsonl"),results,ledger,trials,strict=True):
        ident=a["id"]
        need(ident==res["id"]==decl["id"]==tr["id"] and res["status"]==decl["status"]==tr["status"])
        if res["status"]=="invalid":
            continue
        need(res["status"]=="ok" and res["private_match"])
        n+=len(segment.inspect(a,decl))
        if a["stage"]!="main":
            continue
        if a["policy"]:
            need(res["attribution_mode"]=="indirect_attributed")
            row,meta=audit(a,res,timeline[ident],counts[ident],f)
            windows.append(row)
            correlations.append(meta)
        else:
            need(res["p2"]=="CONTROL_OK")
            controls.append(dict(trial=a["trial"],block=(a["trial"]-1)//4+1,placement=res["placement"],
                         target=res["window"]["target"]["n"],errors=sum(v["errors"] for v in res["window"].values()),
                         all_flows=sum(v["n"] for v in res["window"].values()),drop=res["raw_visibility"]["dropped"],
                         paired_successes=res["raw_visibility"]["forwarded_probes"]))
    need(n==336 and len(windows)==30 and len(controls)==10)
    horizons=[]
    for h in (5,10,15,20,25,30,35):
        key="last_start_from_api"
        horizons.append(dict(seconds=h,n=len(windows),later_start_certain=sum(r[key+"_lo_ns"]>=h*N for r in windows),
                          later_start_possible=sum(r[key+"_hi_ns"]>=h*N for r in windows)))
    omitted=[]
    for block in range(1,11):
        kept=[r for r in windows if r["block"]!=block]
        omitted.append(dict(excluded=block,n=len(kept),**{k+s:statistics.median(r[k+s+"_ns"] for r in kept)/N
            for k in ("last_ok_from_api","compatible_drop_from_api") for s in ("_lo","_hi")}))
    out.mkdir(mode=0o700,exist_ok=False)
    index=[dict(trial=r["trial"],block=r["block"],placement=r["placement"],
                **{k+suffix:round(r[k+suffix+"_ns"]/N,6) for k in
                ("last_start_from_api","last_ok_from_api","compatible_drop_from_api",
                 "response_to_drop","attribution_gap","first_return_from_withdrawal") for suffix in ("_lo","_hi")})
                for r in windows]
    for file,rows in [("horizons",horizons),("omissions_s",omitted),("exposure_s",index),("chronology",windows),("counterchecks",correlations),("controls",controls),("groups",summary(windows))]:
        write(out/(file+".csv"),rows)
    print("P2 · 43 statuts · 336 surveillances · 30 essais de quarantaine · 10 témoins")


if __name__=="__main__":
    arg=argparse.ArgumentParser(description=__doc__)
    arg.add_argument("public30",type=Path)
    arg.add_argument("public25",type=Path)
    arg.add_argument("new_output",type=Path)
    arg.add_argument("--agent",type=Path,default=Path(__file__).resolve().parents[1]/"checks/cilium.json")
    args=arg.parse_args()
    run(args.public30,args.public25,args.new_output,args.agent)
