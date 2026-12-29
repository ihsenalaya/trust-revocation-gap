"""Read-only, exploratory P3 recovery. The registered outcomes and main analysis stay unchanged.

Reads only the failed waves plus small identity, image and attempt registries.
All outputs go to stdout. Never applies the primary replay to a filtered journal.
"""
import argparse
import base64
from collections import Counter, defaultdict
from datetime import datetime
import gzip
import json
from pathlib import Path
import re
from statistics import median
import sys

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from src import p3

NS=10**9
GAP=750_000_000
HORIZONS=(5,10,30,60)


def check(ok,reason):
    if not ok:
        raise ValueError(reason)


def inside(path):
    check(path.is_relative_to(ROOT) and path.resolve()==path,"unsafe_path")
    return path


def rows(path):
    opener=gzip.open if path.suffix==".gz" else open
    with opener(inside(path),"rt",encoding="utf-8-sig") as src:
        return [json.loads(line) for line in src]


def utc_ns(stamp):
    tick=datetime.fromisoformat(stamp.replace("Z","+00:00"))
    check(tick.utcoffset() is not None,"naive_time")
    return int(tick.timestamp())*NS+tick.microsecond*1000


def stats(folder,raw):
    path=inside(folder/"p3-usage.jsonl")
    separate=path.is_file()
    data=rows(path) if separate else [r for r in raw if r["name"]=="usage"]
    failed=[]
    for r in data:
        check(r["attempt_id"]==folder.name,"mixed_usage")
        if r["status"]=="OK" and r["returncode"]==0:
            continue
        failed.append(dict(event=r["event_id"],node=r.get("node"),retry=r.get("retry"),
                           rc=r["returncode"],error=r["error"],
                           duration_s=(r["end"]["mono_ns"]-r["start"]["mono_ns"])/NS))
    return dict(separate_journal=separate,calls=len(data),unknown=len(failed),failures=failed)


def signed(folder,refmap,marker,raw):
    pub=base64.b64encode(inside(folder/"source/public.raw").read_bytes()).decode("ascii")
    issued={}
    entries=rows(folder/"source/evidence_log.jsonl")
    for x in entries:
        st=x["statement"]
        key=(st["subject"],st["version"])
        check(key not in issued and x["signing_key_b64"]==pub and p3.p5_source.source.verify_statement(x),
              "bad_signed_issuance")
        check((st["version"],st["status"]) in ((1,"trusted"),(2,"revoked")),"unexpected_issuance")
        issued[key]=x["payload_sha256"]
    check(set(issued)=={(ref,v) for ref in refmap.values() for v in (1,2)},"issuance_population")
    reads=defaultdict(list)
    writes={}
    seen=set()
    for seq,r in enumerate(rows(folder/"source/access.jsonl"),1):
        check(r["attempt"]==folder.name and r["campaign"]==p3.base.CAMPAIGN and
              r["host"]==marker["host"] and r["seq"]==seq and r["event_id"] not in seen,
              "mixed_source")
        seen.add(r["event_id"])
        check(r["status"]=="OK" and r["returncode"]==0 and r["http_code"]==200 and
              r["start"]["mono_ns"]<=r["end"]["mono_ns"],"source_error")
        x=r["record"]
        st=x["statement"]
        ref=st["subject"]
        version=st["version"]
        check(ref==r["subject"] and x["signing_key_b64"]==pub and
              x["payload_sha256"]==issued[(ref,version)] and p3.p5_source.source.verify_statement(x),
              "read_signature_or_subject")
        if (r["method"],r["route"])==("GET","get"):
            reads[ref,version].append(r)
        else:
            check((r["method"],r["route"])==("POST","revoke") and ref not in writes and version==2,
                  "unexpected_mutation")
            writes[ref]=r
    calls=[r for r in raw if r["name"]=="revoke"]
    lookup={r["result"]["event"]["slot"]:r for r in calls}
    check(len(calls)==len(refmap) and set(lookup)==set(refmap) and
          set(writes)==set(refmap.values()),"missing_trigger")
    values={}
    for slot,ref in refmap.items():
        check(any(x["end"]["mono_ns"]<=marker["start"]["mono_ns"] for x in reads[ref,1]),
              "no_initial_observation")
        call=lookup[slot]
        x=writes[ref]["record"]
        tick=x["statement"]["issued_at"]
        t0=utc_ns(tick)
        commit=utc_ns(x["server_committed_at"])
        check(call["result"]["issued_at"]==tick and call["result"]["server_committed_at"]==x["server_committed_at"]
              and marker["end"]["mono_ns"]<=call["start"]["mono_ns"] and
              call["start"]["utc_ns"]-1000<=t0<=commit<=call["end"]["utc_ns"]+1000,"bad_clock_or_barrier")
        later=[x for x in reads[ref,2] if x["end"]["utc_ns"]>=t0]
        issued_lo=writes[ref]["start"]["mono_ns"]
        issued_hi=writes[ref]["end"]["mono_ns"]
        check(issued_lo>=marker["end"]["mono_ns"] and issued_lo<=issued_hi,"source_time_bounds")
        values[slot]=dict(t0=t0,revoked_read=bool(later),issued_lo=issued_lo,issued_hi=issued_hi)
    return values


def recovery(folder,raw,entry,images,identity):
    """Keep the original invalid status. Recover only independently observed API endpoints."""
    check(raw and raw[-1]["name"]=="failed","not_a_terminated_failure")
    check([x["seq"] for x in raw]==list(range(1,len(raw)+1)) and
          len({x["event_id"] for x in raw})==len(raw),"bad_sequence")
    for x in raw:
        check(x["attempt_id"]==entry["attempt"] and x["campaign"]==p3.base.CAMPAIGN and
              x["namespace"]==entry["namespace"] and x["workers"]==entry["plan"]["workers"] and
              x["size"]==entry["plan"]["size"] and x["host"]==raw[0]["host"] and
              x["start"]["mono_ns"]<=x["end"]["mono_ns"] and x["start"]["utc_ns"]<=x["end"]["utc_ns"],
              "mixed_or_unordered")
    errors=[x for x in raw if x["status"]!="OK" or x["returncode"]!=0]
    check(errors and all(x["name"] in ("failed","usage") for x in errors)
          and any(x["name"]=="usage" for x in errors),"not_isolated_kubelet_failure")
    metrics=[x for x in raw if x["name"]=="metrics"]
    native=p3.operator_check(metrics,allow_legacy=entry["stage"]=="pilot")
    if native:
        check(identity and identity[0]["position"]=="start" and
              all(x["identity"]==native["operator_identity"] for x in identity),"operator_identity")
    markers=[x for x in raw if x["name"]=="barrier"]
    check(len(markers)==1,"no_common_barrier")
    marker=markers[0]
    plans=[x for x in raw if x["name"]=="plan"]
    check(len(plans)==1,"plan_missing")
    order=plans[0]["result"]
    refmap=order["refs"]
    n=len(refmap)
    check(n==entry["plan"]["size"]==marker["result"]["size"] and
          refmap==p3.refs_for(list(refmap.values()),entry["stage"]=="pilot") and
          order["gap_ns"]==GAP and order["stable_s"]==1 and order["follow_s"]==3 and
          order["poll_s"]==.25 and order["horizon_s"]==list(HORIZONS),"protocol_mismatch")
    origins=signed(folder,refmap,marker,raw)
    ids=set(refmap)
    streams={}
    initial={}
    diagnostics={}
    for what in ("pods","assessments","deployments"):
        before=[x for x in raw if x["name"]==what and x["seq"]<marker["seq"]]
        after=[x for x in raw if x["name"]==what and x["seq"]>marker["seq"]]
        check(before and after and all(x["code"]==200 for x in before+after),"missing_or_failed_api")
        ends=[x["end"]["mono_ns"] for x in after]
        gaps=[b-a for a,b in zip(ends,ends[1:])]
        check(all(g>0 for g in gaps),"unordered_api_stream")
        streams[what]=after
        initial[what]=before[-1]["result"]
        diagnostics[what]=dict(n=len(after),max_gap_s=max(gaps)/NS if gaps else None,
             gaps_gt_750ms=sum(g>GAP for g in gaps),
             through_s=(ends[-1]-marker["end"]["mono_ns"])/NS)
    pods=initial["pods"]
    check(len(pods)==n and {p["slot"] for p in pods}==ids and len({p["uid"] for p in pods})==n
          and {p["node"] for p in pods}==set(p3.NODES) and
          len({p["containers"][0]["id"] for p in pods})==n,"invalid_initial_population")
    for p in pods:
        c=p["containers"][0]
        check(p["node"]==order["placements"][p["slot"]] and p["phase"]=="Running" and
              len(p["containers"])==1 and not p["deletion"] and c["ready"] and c["running"] and
              c["id"] and c["restarts"]==0 and c["imageID"].split("@")[-1].split("://")[-1] in images[p["ref"]],
              "image_or_readiness")
    for sample in [pods]+[x["result"] for x in streams["pods"]]:
        check(all(p["slot"] in ids and p["ref"]==refmap[p["slot"]] and p["campaign"]==entry["campaign"]
                  and p["namespace"]==entry["namespace"] for p in sample),"pod_scope")
    for what in ("assessments","deployments"):
        b=initial[what]
        check(set(b)==ids and len({x["uid"] for x in b.values()})==n,"incomplete_initial_objects")
        check(all(set(x["result"])==ids and all(x["result"][s]["uid"]==b[s]["uid"] for s in ids)
                  for x in streams[what]),"object_drift")
    check(all(v["state"]=="TRUSTED" and not v["action"] for v in initial["assessments"].values())
          and all(v["desired"]==1 and not v["marker"] for v in initial["deployments"].values()),"invalid_baseline")

    def state(x,s):
        a=x["result"][s]
        return a["state"]=="REVOKED" and a["action"]=="evict"
    def scale(x,s):
        d=x["result"][s]
        return d["desired"]==0 and d["marker"]=="true"
    last_all=min(v[-1]["end"]["mono_ns"] for v in streams.values())
    last_pod=streams["pods"][-1]["end"]["mono_ns"]
    offsets=[r["end"]["utc_ns"]-r["end"]["mono_ns"] for r in raw if r["seq"]>=marker["seq"]]
    subjects=[]
    for s,src in origins.items():
        t0=src["t0"]
        negatives=[]
        for x in reversed(streams["pods"]):
            if any(p["slot"]==s for p in x["result"]):
                break
            if negatives and negatives[-1]["end"]["mono_ns"]-x["end"]["mono_ns"]>GAP:
                break
            negatives.append(x)
        negatives.reverse()
        confirm=next((x for x in negatives if x["start"]["mono_ns"]-negatives[0]["end"]["mono_ns"]>=NS),None)
        revoked=next((x for x in streams["assessments"] if state(x,s)),None)
        zero=next((x for x in streams["deployments"] if scale(x,s)),None)
        check(not revoked or src["revoked_read"],"missing_signed_read")
        effective=effective_mono=interval=None
        if (confirm and revoked and zero and state(streams["assessments"][-1],s)
                and scale(streams["deployments"][-1],s)):
            effective=max(x["end"]["utc_ns"] for x in (confirm,revoked,zero))
            effective_mono=max(x["end"]["mono_ns"] for x in (confirm,revoked,zero))
            interval=[max(0,effective_mono-src["issued_hi"])/NS,(effective_mono-src["issued_lo"])/NS]
            check(effective>=t0 and interval[1]>=0,"impossible_order")
        subjects.append(dict(slot=s,t0_ns=t0,verified_ns=effective,verified_mono_ns=effective_mono,
            mono_bounds_s=interval,through_s=(last_all-src["issued_hi"])/NS,
            last_horizon_s=max((h for h in HORIZONS if last_all>=src["issued_hi"]+h*NS),default=None),
            state_seq=revoked["seq"] if revoked else None,scale_seq=zero["seq"] if zero else None,
            api_seq=confirm["seq"] if confirm else None))
    complete=[s["verified_ns"] for s in subjects if s["verified_ns"] is not None]
    last=max(s["verified_mono_ns"] for s in subjects) if len(complete)==n else None
    follow_pod=(last_pod-last)/NS if last is not None else None
    follow_all=(last_all-last)/NS if last is not None else None
    check(last is None or follow_pod>=0,"postcondition_unobserved")
    full_window=all(v["through_s"]>=60 for v in subjects)
    ok=full_window or (follow_pod is not None and follow_pod>=3)
    strict=full_window or (follow_all is not None and follow_all>=3)
    rates={}
    for h in HORIZONS:
        observed=sum(s["through_s"]>=h for s in subjects)
        event=sum(s["verified_ns"] is not None and s["verified_ns"]<=s["t0_ns"]+h*NS for s in subjects)
        low=sum(s["mono_bounds_s"] is not None and s["mono_bounds_s"][1]<=h for s in subjects)
        high=sum(s["mono_bounds_s"] is not None and s["mono_bounds_s"][0]<=h for s in subjects)
        rates[str(h)]=dict(cohort=n,observed_to_horizon=observed,events_observed_by_horizon=event,
                           mono_event_count_bounds=[low,high],eligible_by_horizon=event if ok else None)
    convergence=(max(complete)-min(x["t0_ns"] for x in subjects))/NS if last is not None else None
    convergence_bounds=[(last-min(x[k] for x in origins.values()))/NS for k in ("issued_hi","issued_lo")] if last is not None else None
    return dict(eligible_pod_followup=ok,eligible_all_streams_followup=strict,cohort=n,verified=len(complete),
                operator_end_attested=bool(identity and identity[-1]["position"]=="end"),
                api=diagnostics,followup_pods_s=follow_pod,followup_all_s=follow_all,
                utc_minus_mono_span_s=(max(offsets)-min(offsets))/NS,
                convergence_mono_bounds_s=convergence_bounds if ok else None,
                min_observed_s=min(x["through_s"] for x in subjects),rates=rates,
                convergence_s=convergence if ok else None,subjects=subjects)


def analyze(stage="main",details=False):
    check(stage in ("main","pilot"),"stage")
    reg=[r for r in rows(ROOT/"logs/attempts.jsonl") if r.get("stage")==stage and
         r.get("plan",{}).get("exp")=="p3" and r["tag"] in ("start","end")]
    starts=[r for r in reg if r["tag"]=="start"]
    ends=[r for r in reg if r["tag"]=="end"]
    states={r["attempt"]:r["status"] for r in ends}
    check(len(states)==len(ends) and len({r["attempt"] for r in starts})==len(starts),"duplicate_attempt")
    check(set(states)<={r["attempt"] for r in starts},"missing_start")
    identities=defaultdict(list)
    file=ROOT/"logs/identities.jsonl"
    if file.exists():
        for r in rows(file):
            identities[r["attempt"]].append(r)
    images=json.loads(inside(ROOT/"inventory/images.json").read_text(encoding="utf-8-sig"))
    previous={}
    first=[]
    records=[]
    for r in starts:
        key=r["attempt"]
        trial=r["trial"]
        check(r["campaign"]==p3.base.CAMPAIGN and re.fullmatch(r"[a-z0-9._-]+",key) and
              key.startswith(stage+"-") and r.get("retry_of")==previous.get(trial),"trial_or_chain")
        initial=trial not in previous
        if initial:
            first.append(r)
        previous[trial]=key
        if states.get(key)!="invalid":
            continue
        folder=inside(ROOT/("raw" if stage=="main" else "pilots")/key)
        item=dict(trial=trial,attempt=key,first=initial,registry_status="invalid",
                  size=r["plan"]["size"],workers=r["plan"]["workers"],block=r["plan"]["block"],
                  retry_of=r.get("retry_of"),path=folder.relative_to(ROOT).as_posix())
        try:
            raw=rows(folder/"p3.jsonl.gz")
            item["kubelet"]=stats(folder,raw)
            result=recovery(folder,raw,r,images,identities[key])
            if not details:
                result.pop("subjects")
            item["exploratory"]=result
        except (OSError,ValueError,KeyError,TypeError,IndexError,EOFError,AssertionError) as exc:
            # Never include failed raw data or dynamic diagnostic text in the report.
            category=str(exc)
            item["unavailable"]=category if (type(exc) is ValueError and
                        re.fullmatch(r"[a-z_]{1,60}",category)) else type(exc).__name__
        records.append(item)
    selected=[r for r in records if r["first"]]
    cells=[]
    for size,workers in sorted({(x["size"],x["workers"]) for x in records}):
        initial=[r for r in selected if (r["size"],r["workers"])==(size,workers)]
        eligible=[r["exploratory"] for r in initial if r.get("exploratory",{}).get("eligible_pod_followup")]
        strict=[r for r in eligible if r["eligible_all_streams_followup"]]
        catalog=[r for r in first if (r["plan"]["size"],r["plan"]["workers"])==(size,workers)]
        delays=[r["convergence_s"] for r in eligible if r["convergence_s"] is not None]
        cells.append(dict(size=size,workers=workers,first_attempts=len(catalog),
            first_attempt_end_states=dict(Counter(states.get(r["attempt"],"open") for r in catalog)),
            invalid_first=len(initial),eligible_first=len(eligible),eligible_all_streams_first=len(strict),
            cohort_invalid_first=size*len(initial),cohort_eligible_first=size*len(eligible),
            median_convergence_eligible_s=median(delays) if delays else None,
            horizons={str(h):dict(confirmed=sum(r["rates"][str(h)]["eligible_by_horizon"] for r in eligible),
                eligible_artefacts=size*len(eligible),
                full_observation=sum(r["rates"][str(h)]["observed_to_horizon"] for r in eligible))
                      for h in HORIZONS}))
    return dict(stage=stage,analysis="exploratory_invalid_p3_first_attempts_only",
                registered_outcomes_unchanged=True,launched_trials=len(first),all_attempts=len(starts),
                invalid_attempts=len(records),invalid_first=len(selected),cells=cells,records=records)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage",choices=("pilot","main"),default="main")
    parser.add_argument("--details",action="store_true",help="include the Pod, ATA and Deployment sample numbers")
    print(json.dumps(analyze(**vars(parser.parse_args())),ensure_ascii=True,allow_nan=False,sort_keys=True))
