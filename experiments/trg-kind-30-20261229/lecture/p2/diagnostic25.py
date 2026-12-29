"""P2 TRG 3.0. Second reading of the pinned public 2.5 export, without new measurements."""
import argparse
import calendar
import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import statistics
import random
import time
from collections import defaultdict

NS = 10**9
PIN = "6ed8630c9a40a1ca07262ecc1c6b18ab6648259856c8602fadd9444b94392831"


def require(x):
    if not x:
        raise ValueError("unexpected evidence or changed public version")


def check(root):
    manifest = (root/"SHA256SUMS").read_bytes()
    require(hashlib.sha256(manifest).hexdigest()==PIN)
    entries = {name:sha for sha,name in (r.split("  ",1) for r in manifest.decode().splitlines())}
    for path in ["analyse/flux/replay.py","analyse/liaison/verifier.py","analyse/incident.py",
                 "analyse/segments25.py","checks/incident-27-index.json","checks/incident-27.json",
                 *["export/acquisition/"+x for x in ["observations/attempts.jsonl",
                 "observations/plan.jsonl","journal.json","sessions.json"]]]:
        h=hashlib.sha256()
        with (root/path).open("rb") as f:
            for chunk in iter(lambda:f.read(1024*1024),b""):
                h.update(chunk)
        require(h.hexdigest()==entries[path])


def utc(x):
    head,tail=x[:-1].split(".")
    require(x.endswith("Z") and len(tail)==9)
    return calendar.timegm(time.strptime(head,"%Y-%m-%dT%H:%M:%S"))*NS+int(tail)


def module(path):
    spec=importlib.util.spec_from_file_location(path.stem,path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def put(root,name,rows):
    with (root/(name+".csv")).open("x") as f:
        writer=csv.DictWriter(f,fieldnames=rows[0].keys(),lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def measured_samples(a,v,f):
    p=a["policy"]
    first=a["liaison"]["samples"][0]
    prev=None
    for s,raw,qualified in zip(a["liaison"]["samples"],a["samples"],v["samples"],strict=True):
        repo,ep,cep=s["repository"],s["endpoint"],s["cep"]
        require(ep and cep and repo and raw["agent_ok"] and not raw["errors"])
        lower,upper=s["start_ns"],s["end_ns"]
        active=bool(p and lower>=p["creation_ns"][1] and upper<=a["deletion"]["start_ns"])
        policy_list=s["policy_list"]
        listed=bool(p and policy_list["complete"] and len(policy_list["items"])==1 and
                    f.liaison().policy_record(p,policy_list["items"][0]))
        imported=bool(p and f.liaison().rules_of(repo,p))
        baseline=first["endpoint"]
        yield dict(id=a["id"],trial=a["trial"],sample=s["index"],start_rel_lo_ns=lower-a["t0"][1],
                   end_rel_hi_ns=upper-a["t0"][0],width_ns=upper-lower,
                   period_ns=None if prev is None else lower-prev,hubble_ns=raw["hubble_end_ns"]-upper,
                   during=active,selected=s["pod"]["selected"],listed=listed,imported=imported,
                   repository_rev=repo["revision"],realized_rev=ep["revision"],
                   rev_equal=repo["revision"]==ep["revision"],spec_equal=ep["spec"]==ep["realized"],
                   ep_ready=ep["ready"],both=ep["both"],cep_ready=cep["ready"],
                   ep_identity_changed=ep["identity"]!=baseline["identity"],
                   cep_identity_changed=cep["identity"]!=first["cep"]["identity"],
                   identity_equal=ep["identity"]==cep["identity"]==ep["realized_identity"],
                   endpoint_stable=baseline["endpoint"]==ep["endpoint"],
                   client_identity_stable=s["client_cep"]["identity"]==first["client_cep"]["identity"],
                   qualified=qualified is not None,raw_flows=raw["flows"])
        prev=lower


def compatible(event,a,targets,f):
    """Transport consistency only. No causal inference or back-filling an identity."""
    t=event["time_ns"]
    ids=a["identities"]
    src,dst=ids["client"],ids["target"]
    if not (a["t0"][1]<t<=a["t0"][0]+60*NS and event["reason"]=="POLICY_DENIED"
            and event["protocol"]=="TCP" and event["direction"]=="INGRESS"
            and event["verdict"]=="DROPPED" and event["ambiguous"] is False
            and not event["conflicting_direction"] and event["dest_port"]==8080
            and event["source_ip"]==src["ip"] and event["source_uid"]==src["uid"]
            and event["dest_ip"]==dst["ip"] and event["dest_uid"]==dst["uid"]
            and event["node"]==dst["node"] and event["endpoint_explicit"] is True):
        return None
    matches=[p for p in targets[event["source_port"]] if f.lost(p) and f.start_max(p)<=t<=f.end_min(p)]
    return matches[0] if len(matches)==1 else None


def analyze(a,result,record,f,samples):
    v=f.observed(a)
    rows=list(measured_samples(a,v,f))
    samples.extend(rows)
    groups,_=f.clocks_and_probes(a,a["identities"])
    _,exposed,_=f.windows(groups,a["t0"])
    target=exposed["target"]
    require(result["status"]=="ok" and result["private_match"])
    if not a["policy"]:
        require(result["p2"]=="CONTROL_OK" and all(f.success(p) for p in target))
        return None
    require(result["attribution_mode"]=="indirect_attributed" and result["p2"]=="POLICY_BLOCK_OBSERVED")
    slot=dict(id=a["id"],trial=a["trial"],placement=result["placement"],block=(a["trial"]-1)//4+1)
    lo,hi=a["t0"]
    t0=(lo,hi)
    policy=a["policy"]
    creation=policy["creation_ns"]
    delete=result["removal_ns"]
    timed={}
    def point(label,interval,ref="t0",anchor=t0):
        x,y=interval
        require(x<=y)
        timed[label]=dict(**slot,metric=label,ref=ref,lo_ns=x-anchor[1],hi_ns=y-anchor[0])
    def probe(p):
        return [f.end_min(p),f.end(p)]
    def snap(s):
        return [s["start_ns"],s["end_ns"]]
    reads=a["source"]["after"]
    point("revoked_read",[reads["start_ns"],reads["end_ns"]])
    point("decision",[policy["decision_ns"]]*2)
    point("label",policy["label_ns"])
    point("creation",creation)
    point("read_to_decision",[policy["decision_ns"]]*2,"revoked_read_end",[reads["end_ns"]]*2)
    point("decision_to_create",creation,"decision",[policy["decision_ns"]]*2)
    watch=next(e["through_ns"] for e in a["watches"]["policies"]["changes"] if e["type"]=="ADDED")
    point("watch_segment_end",[watch]*2)
    working=[s for s in rows if s["during"]]
    raw=a["samples"]
    def first(key):
        return next((raw[s["sample"]] for s in working if s[key]),None)
    for key in ("listed","imported","qualified","both","ep_identity_changed","cep_identity_changed"):
        s=first(key)
        if s:
            point("first_"+key,snap(s))
    fresh=[p for p in target if f.start(p)>creation[1]]
    successes=[p for p in fresh if f.success(p)]
    loss=next(p for p in target if f.lost(p))
    fifth=f.streak(target,f.lost)[-1]
    require(loss["event_id"]==result["first_loss"]["probe"] and fifth["event_id"]==result["loss_confirmation"]["fifth"]["probe"])
    point("last_ok",probe(successes[-1]))
    point("last_ok_from_api",probe(successes[-1]),"creation",creation)
    point("first_http_failure",probe(loss))
    point("first_http_failure_from_api",probe(loss),"creation",creation)
    point("fifth_http_failure",probe(fifth))
    by_port=defaultdict(list)
    for p in target:
        by_port[p["source_port"]].append(p)
    candidates=[]
    events={}
    for e in a["events"]:
        events[e["event_id"]]=e
        p=compatible(e,a,by_port,f)
        if p:
            candidates.append((e["time_ns"],e["event_id"],p["event_id"]))
    candidates.sort()
    paired=sorted(result["paired_denials"], key=lambda x:x["time_ns"])
    credited={(q["time_ns"],q["event"],q["probe"]) for q in paired}
    require(credited<=set(candidates))
    first_drop=candidates[0][0]
    first_packet=paired[0]["time_ns"]
    point("compatible_drop",[first_drop]*2)
    point("compatible_drop_from_api",[first_drop]*2,"creation",creation)
    point("attributed_drop",[first_packet]*2)
    point("attribution_gap",[first_packet]*2,"compatible_drop",[first_drop]*2)
    selected=result["attribution"]["pairs"]
    require(len(selected)==5)
    fifth_packet=selected[-1]["time_ns"]
    point("fifth_attributed_drop",[fifth_packet]*2)
    by_id={p["event_id"]:p for p in a["probes"]}
    point("first_attributed_http",probe(by_id[result["first_attributed_failure"]["probe"]]))
    confirmed=probe(by_id[selected[-1]["probe"]])
    point("fifth_attributed_http",confirmed)
    # Right-hand snapshots and Hubble reads are necessary evidence, not verdicts.
    idx={packet["event_id"]:packet["index"] for packet in a["liaison"]["packets"]}
    bracket=max(q["brackets_ns"][1][1] for q in selected)
    read_end=max(raw[idx[q["event"]]]["hubble_end_ns"] for q in selected)
    ready=max(bracket,read_end,confirmed[1])
    point("brackets_end",[bracket]*2)
    point("packets_read_end",[read_end]*2)
    point("series_inputs_end",[ready]*2)
    point("series_inputs_delay",[ready]*2,"fifth_attributed_http",confirmed)
    point("withdrawal",delete)
    for flow in f.FLOWS:
        good=[p for p in groups[flow] if f.start(p)>delete[1] and f.end(p)<=delete[0]+15*NS]
        back=f.streak(good,f.success)
        require([p["event_id"] for p in back]==result["recovery"][flow]["probes"])
        if flow=="target":
            point("target_first_return",probe(next(p for p in good if f.success(p))))
            point("first_return_from_withdrawal",probe(next(p for p in good if f.success(p))),"withdrawal",delete)
            point("fifth_return_from_withdrawal",probe(back[-1]),"withdrawal",delete)
        point("fifth_return_"+flow,probe(back[-1]))
    join=a["segments25"]["join"]
    duration=utc(record["end"])-utc(record["start"])
    require(duration>join>=a["stop_ns"])
    point("stop",[a["stop_ns"]]*2)
    point("watch_join",[join]*2)
    # The epoch is initialized inside the runner after start. Native evidence
    # and result cannot be complete until join, and have been written by end.
    point("full_inputs_outer",[join,duration])
    point("native_verdict_outer",[join,duration])
    stale=[s for s in working if s["imported"] and s["listed"] and
           s["rev_equal"] and not s["spec_equal"] and not s["ep_ready"] and not s["both"]]
    def subsequent(s):
        return [p for p in successes if f.start(p)>raw[s["sample"]]["end_ns"]]
    ok_after_stale=subsequent(stale[0]) if stale else []
    ok_after_import=[p for p in successes if f.start(p)>first("imported")["end_ns"]]
    ok_after_qualified=[p for p in successes if f.start(p)>first("qualified")["end_ns"]]
    def post_stamp(t):
        return [p for p in successes if f.start(p)>t]
    visible=result["raw_visibility"]
    # Conservative novelty check over every earlier recorded target port.
    prior_ports=set()
    unseen=set()
    for p in groups["target"]:
        if p["source_port"] not in prior_ports:
            unseen.add(p["event_id"])
        prior_ports.add(p["source_port"])
    old_id=a["liaison"]["samples"][0]["endpoint"]["identity"]
    old_forwards=set()
    target_id=a["identities"]["target"]
    for e in a["events"]:
        if not (e["verdict"]=="FORWARDED" and e["protocol"]=="TCP" and e["dest_port"]==8080
                and e["node"]==target_id["node"] and e["ambiguous"] is False and e["identity"]==old_id
                and e["endpoint"]==a["liaison"]["samples"][0]["endpoint"]["endpoint"]
                and e["endpoint_explicit"] is True):
            continue
        matching=[p for p in by_port[e["source_port"]] if f.success(p)
                  and f.start_max(p)<=e["time_ns"]<=f.end_min(p)]
        if len(matching)==1:
            old_forwards.add(matching[0]["event_id"])
    matched_state={s["identity"] for s in v["realizations"]}
    require(len(matched_state)==1)
    first_match=events[candidates[0][1]]
    valid_new=[p for p in ok_after_stale if p["event_id"] in unseen]
    observed_old=[p for p in valid_new if p["event_id"] in old_forwards]
    if observed_old:
        point("last_ok_old_identity",probe(observed_old[-1]),"creation",creation)
    first_qualified=first("qualified")
    point("qualification_gap",snap(first_qualified),"compatible_drop",[first_drop]*2)
    point("compatible_to_failure",probe(loss),"compatible_drop",[first_drop]*2)
    counts=dict(**slot,targets=len(target),after_creation=len(fresh),ok_post=len(successes),
                distinct_ok_ports=len(set(p["source_port"] for p in successes)),
                ok_stale_new_port=len(valid_new),ok_stale_new_port_forward_old_id=len(observed_old),
                ok_after_import=len(ok_after_import),ok_after_stale=len(ok_after_stale),
                ok_after_watch=len(post_stamp(watch)),ok_after_qualified=len(ok_after_qualified),
                ok_after_loss=len(post_stamp(f.end(loss))),sample_n=len(raw),active_n=len(working),
                stale_n=len(stale),drops=visible["dropped"],tagged=sum(e["policy_uid"] is not None
                for e in a["events"] if e["verdict"]=="DROPPED" and hi<e["time_ns"]<=lo+60*NS),
                compatible=len(candidates),compatible_probes=len({p for _,_,p in candidates}),
                first_candidate_attributed=candidates[0] in credited,
                attributed_packets=visible["independent"],credited_probes=len(credited),
                before_snapshot=first_drop<first("qualified")["end_ns"],
                loss_identity_new=events[candidates[0][1]]["identity"]!=a["liaison"]["samples"][0]["endpoint"]["identity"],
                first_drop_matches_later_identity=first_match["identity"] in matched_state,
                first_drop_matches_stable_endpoint=first_match["endpoint"]==a["liaison"]["samples"][0]["endpoint"]["endpoint"],
                first_attributed_after_snapshot=first_packet>first("qualified")["end_ns"])
    return counts,list(timed.values())


def run(root,dest):
    root=root.resolve()
    check(root)
    f=module(root/"analyse/flux/replay.py")
    segment=module(root/"analyse/segments25.py")
    base=root/"export/acquisition"
    f.local_module("incident.py").audit(base)
    src=base/"observations"
    results,summary,missing=f.summarize(src)
    require(not missing and summary["available"] and summary["private_matches"]==43
            and summary["retries"]==1 and summary["main"]["completed"]==40)
    journal=json.loads((base/"journal.json").read_bytes())["attempts"]
    samples,counts,times=[],[],[]
    watches=0
    arms=[]
    for a,r,decl in zip(f.records(src/"attempts.jsonl"),results,journal,strict=True):
        require(a["id"]==r["id"]==decl["id"] and r["status"]==decl["status"])
        arms.append({k:r[k] for k in ("id","stage","trial","arm","placement","status","p2","attribution_mode","retry_of")})
        if r["status"]=="invalid":
            continue
        watches+=len(segment.inspect(a,decl))
        if a["stage"]=="main":
            got=analyze(a,r,decl,f,samples)
            if got:
                row,metrics=got
                counts.append(row)
                times.extend(metrics)
    require(len(counts)==30 and watches==336)
    by_metric=defaultdict(list)
    for row in times:
        for population in ["all",row["placement"]]:
            by_metric[population,row["metric"],row["ref"]].append(row)
    summary=[]
    seed=random.Random(20261229)
    draws=[seed.choices(range(1,11),k=10) for _ in range(10000)]
    for (population,metric,ref),rows in sorted(by_metric.items()):
        lo,hi=[[r[k] for r in rows] for k in ("lo_ns","hi_ns")]
        by_block=defaultdict(list)
        for r in rows:
            by_block[r["block"]].append((r["hi_ns"]+r["lo_ns"])/(2*NS))
        ci_lo=ci_hi=None
        if (len(rows)==(30 if population=="all" else 15) and len(by_block)==10
                and metric not in ("native_verdict_outer","full_inputs_outer")):
            medians=sorted(statistics.median([v for k in draw for v in by_block[k]]) for draw in draws)
            ci_lo,ci_hi=medians[249],medians[9749]
        summary.append(dict(population=population,metric=metric,ref=ref,n=len(rows),
                            planned=30 if population=="all" else 15,
                            min_lo_s=min(lo)/NS,median_lo_s=statistics.median(lo)/NS,
                            median_hi_s=statistics.median(hi)/NS,max_hi_s=max(hi)/NS,
                            bootstrap_mid_low95_s=ci_lo,bootstrap_mid_high95_s=ci_hi))
    dest.mkdir(mode=0o700,exist_ok=False)
    for key,rows in [("trials",arms),("samples",samples),("counts",counts),("intervals",times),("timing",summary)]:
        put(dest,key,rows)
    print("2.5 vérifiée · 43 tentatives ·",watches,"surveillances ·",len(samples),"instantanés principaux")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("public25",type=Path)
    parser.add_argument("new_dest",type=Path)
    args=parser.parse_args()
    run(args.public25,args.new_dest)
