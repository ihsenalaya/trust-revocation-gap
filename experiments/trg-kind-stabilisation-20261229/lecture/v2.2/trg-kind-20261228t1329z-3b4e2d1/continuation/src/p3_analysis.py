"""Read-only aggregate P3 analysis. Never combines pilots with campaign waves."""

import argparse
import base64
from collections import Counter, defaultdict
import gzip
import json
import math
from pathlib import Path
import random
from statistics import median, mean
import sys

if __package__:
    from . import p3
else:
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    from src import p3


ROOT=p3.BASE
require=p3.require
HORIZONS=p3.HORIZONS
MEASURES=("spread_s","convergence_s","first_read_median_s","state_median_s",
          "api_confirmation_median_s","verified_median_s","queue_mean_s","work_mean_s",
          "queue_minus_work_s","queue_depth_peak","workqueue_requeues","reconcile_errors",
          "request_count","transport_failures","http_429","client_wait_s","controller_cpu_s",
          "controller_rss_peak_bytes","node_peak_usage_nanocores","node_min_available_bytes",
          "sample_median_s","sample_max_s","reappearances","replacement_uids","replacement_running_uids","holes",
          "operator_calls_per_artifact","operator_headers_s","collector_mean_s","status_update_mean_s",
          "kubelet_calls","kubelet_unknown","kubelet_recovered",
          "source_errors","available_reads","patch_requests","eviction_requests")


def _safe(file):
    path=Path(file)
    if not path.is_absolute():
        path=ROOT/path
    require(path.resolve()==path and path.is_relative_to(ROOT),"linked or foreign file")
    return path


def _lines(file):
    path=_safe(file)
    op=gzip.open if path.suffix==".gz" else open
    with op(path,"rt",encoding="utf-8-sig") as f:
        return [json.loads(line) for line in f]


def _verify_source(path,wave):
    public=base64.b64encode(_safe(path/"source/public.raw").read_bytes()).decode("ascii")
    refs={a["ref"] for a in wave["artifacts"]}
    log={}
    for entry in _lines(path/"source/evidence_log.jsonl"):
        statement=entry["statement"]
        ref,version=statement["subject"],statement["version"]
        require(entry["signing_key_b64"]==public and p3.p5_source.source.verify_statement(entry)
                and ref in refs and (ref,version) not in log and
                (version,statement["status"]) in ((1,"trusted"),(2,"revoked")),
                "invalid signed issuance")
        log[(ref,version)]=entry["payload_sha256"]
    require(len(log)==2*wave["size"],"unexpected source issue count")
    access=_lines(path/"source/access.jsonl")
    require(len({x["event_id"] for x in access})==len(access),"duplicate source event")
    for seq,x in enumerate(access,1):
        require(x["seq"]==seq and x["attempt"]==wave["attempt_id"] and
                x["campaign"]==wave["campaign"] and x["host"]==wave["host"] and
                x["start"]["mono_ns"]<=x["end"]["mono_ns"] and
                (x["route"],x["method"]) in {("get","GET"),("revoke","POST")},"foreign access")
        if x["status"]=="OK":
            require(x["record"]["payload_sha256"]==log[(x["subject"],x["record"]["statement"]["version"])],
                    "read does not match issuance")


def _present(fn,values):
    xs=[v for v in values if v is not None]
    return fn(xs) if xs else None


def _check_usage(calls,raw):
    groups=defaultdict(list)
    success={}
    require(len({x["event_id"] for x in calls})==len(calls),"duplicate kubelet sample")
    for x in calls:
        require(x["start"]["mono_ns"]<=x["end"]["mono_ns"] and x["only_cpu_and_memory"] and
                x["node"] in p3.NODES and x["campaign"]==p3.base.CAMPAIGN and
                x["attempt_id"]==raw[0]["attempt_id"],"wrong kubelet stream")
        groups[x["sample_id"]].append(x)
        if x["status"]=="OK":
            require(x["returncode"]==0 and not x["error"],"inconsistent kubelet success")
            success[x["event_id"]]=p3.validate_usage(x["result"],x["node"])
        else:
            require(x["status"]=="UNKNOWN" and x["error"] in p3.TRANSIENT_USAGE
                    and x["result"] is None,"bad retry")
    for group in groups.values():
        require(1<=len(group)<=3 and [x["retry"] for x in group]==list(range(len(group))) and
                len({x["node"] for x in group})==1 and group[-1]["status"]=="OK" and
                all(x["status"]=="UNKNOWN" for x in group[:-1]),"incomplete kubelet sample")
        for a,b in zip(group,group[1:]):
            require(b["start"]["mono_ns"]-a["end"]["mono_ns"]>=
                    (500_000_000 if b["retry"]==1 else 1_500_000_000),"retry delay")
    accepted=[r["result"] for r in raw if r["name"]=="usage"]
    require(len(success)==len(accepted)==len(groups) and all(
        success[x["usage_event"]]=={k:v for k,v in x.items() if k not in ("usage_event","retry")}
        for x in accepted),"kubelet journal mismatch")
    return dict(kubelet_calls=len(calls),kubelet_unknown=len(calls)-len(success),
                kubelet_recovered=sum(len(g)>1 for g in groups.values()))


def _sensitivity(polls,wave):
    """Count list-level holes once. Contrast final confirmation with first valid streak."""
    last=None
    gaps=[]
    cohort={x["slot"]:x for x in wave["artifacts"]}
    active={}
    first={}
    final={}
    for row in polls:
        now=row["end"]["mono_ns"]
        if last is not None and now-last[0]>p3.GAP:
            gaps.append(dict(before=last[1],after=row["seq"],elapsed_s=(now-last[0])/p3.NS))
            active.clear()
            final.clear()
        last=(now,row["seq"])
        seen={x["slot"] for x in row["result"]}
        for k,item in cohort.items():
            if k in seen:
                active.pop(k,None)
                final.pop(k,None)
                continue
            active.setdefault(k,now)
            if row["start"]["mono_ns"]-active[k]>=p3.NS:
                t=(row["end"]["utc_ns"]-item["t0_ns"])/p3.NS
                first.setdefault(k,t)
                final.setdefault(k,t)
    early={}
    for slot,item in cohort.items():
        require(item["api_confirmation_s"]==final.get(slot),"final streak disagreement")
        if slot in first and item["state_seen_s"] is not None and item["scale_seen_s"] is not None:
            early[slot]=max(first[slot],item["state_seen_s"],item["scale_seen_s"])
    require(sum(x["gaps"] for x in cohort.values())==len(gaps)*len(cohort),"gap count mismatch")
    return dict(holes=len(gaps),gap_intervals=gaps,affected_artifact_gaps=len(gaps)*len(cohort),
                first_verified_by_horizon={str(h):sum(t<=h for t in early.values()) for h in HORIZONS},
                first_verified_s=early)


def reduce_wave(path):
    """One unit only. Confirm all source statements and HTTP/API cross-checks."""
    path=_safe(path)
    require(path.parent in (ROOT/"raw",ROOT/"pilots"),"unexpected attempt folder")
    wave=json.loads(_safe(path/"p3-wave.jsonl").read_text(encoding="utf-8"))
    require(path.name==wave["attempt_id"] and wave["campaign"]==p3.base.CAMPAIGN and
            wave["target"]=="kind-wsl" and wave["variant"]=="kind-wsl-api-grace0","unexpected target")
    transport=p3.audit(path)
    _verify_source(path,wave)
    raw=_lines(path/"p3.jsonl.gz")
    # Extra cross-check of runtime image linkage against the original pinned image map.
    ids=json.loads(_safe(ROOT/"inventory/images.json").read_text(encoding="utf-8-sig"))
    baseline=next(r for r in raw if r["name"]=="plan")["result"]
    require(baseline["stable_s"]==1 and baseline["gap_ns"]==p3.GAP and
            set(baseline["placements"].values())==set(p3.NODES),"measurement parameters changed")
    for a in wave["artifacts"]:
        require(a["image_id"].split("@")[-1].split("://")[-1] in ids[a["ref"]],"unverified image")
    marker=next(r for r in raw if r["name"]=="barrier")
    usage=[r["result"] for r in raw if r["name"]=="usage" and r["seq"]>marker["seq"]]
    require(set(e["name"] for e in usage)==set(p3.NODES),"missing node samples")
    usage_file=_safe(path/"p3-usage.jsonl")
    if usage_file.is_file():
        accounting=_check_usage(_lines(usage_file),raw)
    else:
        require(wave["pilot"] and all("usage_event" not in x for x in usage),
                "missing independent kubelet stream")
        accounting=dict(kubelet_calls=sum(x["name"]=="usage" for x in raw),
                        kubelet_unknown=None,kubelet_recovered=None)
    stamp_end=max(r["end"]["utc_ns"] for r in raw if r["name"]=="pods")
    m=wave["metrics"]
    q,w=m["queue"]["mean_s"],m["work"]["mean_s"]
    per=wave["artifacts"]
    require(wave["size"]==len(per) and wave["size"]>0,"invalid cohort")
    times={x["slot"]:x["t0_ns"] for x in per}
    sensitivity=_sensitivity([r for r in raw if r["name"]=="pods" and r["seq"]>marker["seq"]],wave)
    extra={uid:dict(slot=x["slot"],uid=uid,phases=[],running_samples=0,sequences=[],
                    first_seen_s=None,last_seen_s=None,first_running_s=None,last_running_s=None,
                    running_sequences=[],container_ids=[])
           for x in per for uid in x["replacements"]}
    for row in raw:
        if row["name"]!="pods" or row["seq"]<=marker["seq"]:
            continue
        for pod in row["result"]:
            if pod["uid"] not in extra:
                continue
            e=extra[pod["uid"]]
            require(e["slot"]==pod["slot"],"replacement assignment changed")
            dt=(row["end"]["utc_ns"]-times[pod["slot"]])/p3.NS
            if e["first_seen_s"] is None:
                e["first_seen_s"]=dt
            e["last_seen_s"]=dt
            e["sequences"].append(row["seq"])
            if pod["phase"] not in e["phases"]:
                e["phases"].append(pod["phase"])
            if any(c["running"] for c in pod["containers"]):
                e["running_samples"]+=1
                if e["first_running_s"] is None:
                    e["first_running_s"]=dt
                e["last_running_s"]=dt
                e["running_sequences"].append(row["seq"])
                for c in pod["containers"]:
                    if c["running"]:
                        require(c["imageID"].split("@")[-1].split("://")[-1] in ids[pod["ref"]]
                                and c["id"],"replacement lacks runtime identity")
                        if c["id"] not in e["container_ids"]:
                            e["container_ids"].append(c["id"])
    if wave["status"]=="censored":
        require(all(stamp_end>=a["t0_ns"]+max(HORIZONS)*p3.NS for a in per
                    if a["verified_s"] is None),"incomplete observation window")
    def med(k):
        return _present(median,(x[k] for x in per))
    rates={}
    for h in HORIZONS:
        ok=sum(x["verified_s"] is not None and x["verified_s"]<=h for x in per)
        unknown=sum(x["outcome"]=="observation_gap" for x in per)
        require(wave["by_horizon"][str(h)]=={"confirmed":ok,"total":len(per)},"deadline replay")
        rates[str(h)]=dict(confirmed=ok,unknown=unknown,total=len(per),rate=ok/len(per))
    return dict(attempt=path.name,path=path.relative_to(ROOT).as_posix(),block=wave["block"],
           size=wave["size"],workers=wave["workers"],status=wave["status"],pilot=wave["pilot"],
           node_counts=wave["counts"]["nodes"],spread_s=wave["spread_s"],convergence_s=wave["convergence_s"],
           **accounting,
           first_read_median_s=med("first_read_s"),state_median_s=med("state_seen_s"),
           api_confirmation_median_s=med("api_confirmation_s"),verified_median_s=med("verified_s"),
           observed_n={k:sum(item[k] is not None for item in per)
                       for k in ("first_read_s","state_seen_s","api_confirmation_s","verified_s")},
           rates=rates,queue_mean_s=q,work_mean_s=w,queue_depth_peak=m["queue_depth_peak"],
           queue_minus_work_s=q-w if q is not None and w is not None else None,
           workqueue_requeues=m["retries"],reconcile_errors=m["errors"],
           request_count=transport["operator_calls"],transport_failures=transport["transport_failures"],
           http_429=transport["http_429"],client_wait_s=m["throttle"]["total_s"],
           controller_cpu_s=m["cpu_s"],controller_rss_peak_bytes=m["rss_peak_bytes"],
           node_peak_usage_nanocores=_present(max,((x.get("cpu") or {}).get("usageNanoCores") for x in usage)),
           node_min_available_bytes=_present(min,((x.get("memory") or {}).get("availableBytes") for x in usage)),
           sample_median_s=_present(median,transport["pod_list_intervals_s"]),
           sample_max_s=_present(max,transport["pod_list_intervals_s"]),
           reappearances=sum(x["reappearances"] for x in per),**sensitivity,
           replacement_uids=len(extra),replacement_running_uids=sum(x["running_samples"]>0 for x in extra.values()),
           replacement_records=list(extra.values()),
           operator_calls_per_artifact=transport["operator_calls"]/len(per),
           operator_headers_s=transport["operator_time_to_headers_s"],
           collector_mean_s=m["phases"]["collector"]["mean_s"],
           status_update_mean_s=m["phases"]["status_update"]["mean_s"],
           source_errors=wave["instrumentation"]["source_errors"],
           available_reads=wave["instrumentation"]["source_gets"],
           patch_requests=sum(len(x["patch"]) for x in transport["artifacts"]),
           eviction_requests=sum(len(x["eviction"]) for x in transport["artifacts"]))


def _q(xs,p):
    xs=sorted(xs)
    pos=(len(xs)-1)*p
    a=math.floor(pos)
    b=math.ceil(pos)
    return xs[a]+(xs[b]-xs[a])*(pos-a)


def _bootstrap(values,fn,draws,key):
    if len(values)<5:
        return None
    if len(set(values))==1:
        return [values[0],values[0]]
    rng=random.Random(key)
    samples=[fn(rng.choices(values,k=len(values))) for _ in range(draws)]
    return [_q(samples,.025),_q(samples,.975)]


def _stats(xs,draws,key):
    xs=[x for x in xs if x is not None]
    require(all(math.isfinite(x) for x in xs),"non-finite metric")
    return dict(n=len(xs),median=median(xs) if xs else None,
                q25=_q(xs,.25) if xs else None,q75=_q(xs,.75) if xs else None,
                p95=_q(xs,.95) if len(xs)>=20 else None,p99=_q(xs,.99) if len(xs)>=100 else None,
                median_ci95=_bootstrap(xs,median,draws,key))


def _cell(size,workers,starts,expected,draws,seed):
    first=[r for r in starts if r["first"]]
    waves=[r["wave"] for r in first if r.get("wave")]
    unknown_n=len(first)-len(waves)
    metrics={k:_stats([w[k] for w in waves],draws,f"{seed}-cell-{size}-{workers}-{k}")
             for k in MEASURES}
    rates={}
    for h in HORIZONS:
        sample=[w["rates"][str(h)] for w in waves]
        total=sum(v["total"] for v in sample)
        confirmed=sum(v["confirmed"] for v in sample)
        missing=sum(v["unknown"] for v in sample)
        all_n=len(first)*size
        ci=_bootstrap([v["rate"] for v in sample],mean,draws,f"{seed}-rate-{size}-{workers}-{h}")
        rates[str(h)]=dict(confirmed=confirmed,observed_cohort=total,uncertain=missing,
             observed_proportion=confirmed/total if total else None,
             wave_bootstrap_ci95=ci,launched_first_cohort=all_n,
             observable_bounds=[confirmed/all_n,(confirmed+missing+unknown_n*size)/all_n] if all_n else None,
             first_streak_confirmed=sum(w["first_verified_by_horizon"][str(h)] for w in waves),
             all_confirmed_waves=sum(v["confirmed"]==size for v in sample),
             valid_waves=len(sample))
    q=metrics["queue_minus_work_s"]
    evidence="indéterminé"
    if q["median_ci95"] and q["median_ci95"][0]>0:
        evidence="attente moyenne en file supérieure au travail moyen, sans attribution causale"
    elif q["median_ci95"] and q["median_ci95"][1]<0:
        evidence="travail moyen supérieur à l’attente moyenne en file, sans attribution causale"
    require(expected is None or expected>=len(first),"more independent waves than scheduled")
    return dict(size=size,workers=workers,planned=expected,attempts=len(starts),launched=len(first),
                finished=sum(s["status"] in ("ok","censored","failed") for s in first),
                valid=len(waves),invalid=sum(s["status"]=="invalid" for s in first),
                interrupted=sum(s["status"]=="interrupted" for s in first),
                censored=sum(w["status"]=="censored" for w in waves),
                unrun=expected-len(first) if expected is not None else None,
                valid_attempts=sum("wave" in r for r in starts),
                waves_with_http_429=(sum(bool(w["http_429"]) for w in waves)
                                    if any(w["http_429"] is not None for w in waves) else None),
                all_attempt_statuses=dict(Counter(r["status"] for r in starts)),
                metrics=metrics,by_horizon=rates,queue_vs_work=evidence)


def _sign_test(differences):
    """Exact two-sided paired sign test. Zero differences are reported but not tested."""
    n=sum(v!=0 for v in differences)
    if n<6:
        return None
    plus=sum(v>0 for v in differences)
    return min(1.,2*sum(math.comb(n,k) for k in range(min(plus,n-plus)+1))/2**n)


def _paired(cells,starts,draws,seed):
    # Pre-specified adjacent increases on each axis. A single Holm family.
    grouped=defaultdict(dict)
    for entry in starts:
        wave=entry.get("wave")
        if not entry["first"] or not wave or not wave["block"]:
            continue
        key=(wave["size"],wave["workers"])
        require(wave["block"] not in grouped[key],"duplicate independent block")
        grouped[key][wave["block"]]=wave
    rows=[]
    for a in sorted(cells):
        for b in ((a[0]*2,a[1]),(a[0],a[1]*2)):
            if b not in cells:
                continue
            common=sorted(set(grouped[a]) & set(grouped[b]))
            for k in ("confirmed_10s","queue_mean_s","convergence_s"):
                def value(w):
                    return w["rates"]["10"]["rate"] if k=="confirmed_10s" else w[k]
                pairs=[(i,value(grouped[a][i]),value(grouped[b][i])) for i in common]
                delta=[dict(block=i,difference=y-x) for i,x,y in pairs if x is not None and y is not None]
                diffs=[v["difference"] for v in delta]
                rows.append(dict(start=list(a),end=list(b),metric=k,paired=delta,
                         complete_pairs_only=(k=="convergence_s"),available_blocks=len(common),
                         summary=_stats(diffs,draws,f"{seed}-pair-{a}-{b}-{k}"),
                         sign_p=_sign_test(diffs),holm_p=None))
    ordered=sorted((r["sign_p"],idx) for idx,r in enumerate(rows) if r["sign_p"] is not None)
    last=0
    for j,(p,idx) in enumerate(ordered):
        last=max(last,min(1.,p*(len(rows)-j)))
        rows[idx]["holm_p"]=last
    return rows


def _signals(cells,contrasts):
    """Report the earliest corroborated queue rise at fixed concurrency, never a causal claim."""
    out=[]
    for workers in sorted({c["workers"] for c in cells}):
        matched=sorted([c for c in cells if c["workers"]==workers],key=lambda c:c["size"])
        entry=dict(workers=workers,first_queue_signal=None,first_http_429=None,descriptive_queue_rise=None)
        for c in matched:
            if c["waves_with_http_429"] and entry["first_http_429"] is None:
                entry["first_http_429"]=c["size"]
            if entry["first_queue_signal"] is not None:
                continue
            size=c["size"]
            lower=c["metrics"]["queue_minus_work_s"]["median_ci95"]
            adj={r["metric"]:r for r in contrasts if r["start"]==[size//2,workers] and
                 r["end"]==[size,workers]}
            def positive(name):
                return (name in adj and adj[name]["summary"]["median"] is not None and
                        adj[name]["summary"]["median"]>0 and adj[name]["holm_p"] is not None and
                        adj[name]["holm_p"]<.05)
            def increase(name):
                return (name in adj and adj[name]["summary"]["median_ci95"] and
                        adj[name]["summary"]["median_ci95"][0]>0)
            if (entry["descriptive_queue_rise"] is None and lower and lower[0]>0 and
                    increase("queue_mean_s") and increase("convergence_s")):
                entry["descriptive_queue_rise"]=dict(from_size=size//2,to_size=size,
                    queue_increase_s=adj["queue_mean_s"]["summary"]["median"],
                    convergence_increase_s=adj["convergence_s"]["summary"]["median"],
                    formal_test=False)
            if (lower and lower[0]>0 and positive("queue_mean_s") and positive("convergence_s")
                    and not c["censored"] and not c["invalid"] and not c["interrupted"]
                    and not c["unrun"]):
                entry["first_queue_signal"]=dict(from_size=size//2,to_size=size,
                    queue_increase_s=adj["queue_mean_s"]["summary"]["median"],
                    convergence_increase_s=adj["convergence_s"]["summary"]["median"])
        out.append(entry)
    return out


def _read_registry(registry,stage):
    reg=_lines(registry) if isinstance(registry,(str,Path)) else list(registry)
    selected=[r for r in reg if r.get("stage")==stage and r.get("plan",{}).get("exp")=="p3"]
    starts=[r for r in selected if r["tag"]=="start"]
    require(len({x["attempt"] for x in starts})==len(starts),"duplicate attempt")
    ends=[r for r in selected if r["tag"]=="end"]
    statuses={r["attempt"]:r["status"] for r in ends}
    require(len(statuses)==len(ends) and set(statuses)<={x["attempt"] for x in starts},
            "unmatched or repeated outcome")
    folder="pilots" if stage=="pilot" else "raw"
    seen={}
    out=[]
    for r in starts:
        require(r["campaign"]==p3.base.CAMPAIGN,"foreign campaign")
        alias=r["trial"]
        key=r["attempt"]
        require(r.get("retry_of")==seen.get(alias),"retry chain mismatch")
        status=statuses.get(key,"interrupted")
        item=dict(trial=alias,attempt=key,first=alias not in seen,status=status,
                  block=r["plan"]["block"],size=r["plan"]["size"],workers=r["plan"]["workers"],
                  protocol=r["protocol"],retry_of=r.get("retry_of"))
        if status in ("ok","censored","failed"):
            item["wave"]=reduce_wave(ROOT/folder/key)
            w=item["wave"]
            require(w["pilot"]==(stage=="pilot") and all(w[k]==item[k] for k in
                    ("size","workers","block","status")),"registry differs from archived wave")
        elif status not in ("invalid","interrupted"):
            raise ValueError("unrecognized wave status")
        seen[alias]=key
        out.append(item)
    return out


def _read_paths(paths,stage):
    result=[]
    for x in paths:
        path=_safe(x)
        if path.name in ("p3-wave.jsonl","p3.jsonl.gz"):
            path=path.parent
        w=reduce_wave(path)
        require(w["pilot"]==(stage=="pilot"),"pilot/main mismatch")
        result.append(dict(trial=path.name,attempt=path.name,first=True,block=w["block"],
                           size=w["size"],workers=w["workers"],status=w["status"],wave=w))
    require(len({r["attempt"] for r in result})==len(result),"repeated attempt path")
    return result


def analyze(paths=None, *, registry=None, stage="main", plan=None, seed=20261227, draws=5000):
    """Provide one source of trials. Registry is authoritative for failed or interrupted attempts.

    plan may be a protocol path, decoded protocol or list of planned cells.
    Counts stay missing if cells were not scheduled explicitly.
    """
    require(stage in ("main","pilot") and type(draws) is int and draws>=100,"stage or sample count")
    require((paths is None)!=(registry is None),"choose registry or attempt directories")
    starts=_read_registry(registry,stage) if registry is not None else _read_paths(paths,stage)
    if stage=="main" and registry is not None:
        if len({r["protocol"] for r in starts})>1:
            from src.versions import audit
            audit(starts)
    if isinstance(plan,(Path,str)):
        plan=json.loads(_safe(plan).read_text(encoding="utf-8-sig"))
    if isinstance(plan,dict):
        plan=plan[stage]
    counts=None
    if plan is not None:
        counts=Counter((r["size"],r["workers"]) for r in plan if
                      r.get("exp","").lower()=="p3" or r.get("experiment","").lower()=="p3")
    by_cell=defaultdict(list)
    for item in starts:
        by_cell[item["size"],item["workers"]].append(item)
    if counts is not None:
        require(set(by_cell)<=set(counts),"unplanned P3 cell")
    groups=set(counts or {})|set(by_cell)
    cells=[_cell(n,w,by_cell[n,w],counts[n,w] if counts is not None else None,draws,seed)
           for n,w in sorted(groups)]
    contrasts=_paired(groups,starts,draws,seed) if stage=="main" else []
    return dict(experiment="P3",stage=stage,target="kind-wsl",variant="kind-wsl-api-grace0",
        source="registry" if registry is not None else "paths",bootstrap_unit="whole_wave",
        bootstrap_seed=seed,bootstrap_draws=draws,primary="first_attempt",
        scheduled=sum(counts.values()) if counts is not None else None,
        launched=sum(v["first"] for v in starts),attempts=len(starts),
        valid=sum(v["first"] and "wave" in v for v in starts),
        valid_attempts=sum("wave" in v for v in starts),
        cells=cells,contrasts=contrasts,records=starts,
        bottleneck_signals=_signals(cells,contrasts) if stage=="main" else [])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    source=parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--registry")
    source.add_argument("--paths",nargs="+")
    parser.add_argument("--plan")
    parser.add_argument("--stage",choices=("pilot","main"),default="main")
    parser.add_argument("--seed",type=int,default=20261227)
    parser.add_argument("--draws",type=int,default=5000)
    args=parser.parse_args()
    print(json.dumps(analyze(**vars(args)),sort_keys=True,allow_nan=False,ensure_ascii=True))


if __name__=="__main__":
    main()
