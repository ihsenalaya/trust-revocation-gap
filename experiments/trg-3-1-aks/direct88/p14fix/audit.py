"""Private paired replay. No cluster calls. Keep the two original blobs untouched."""
import importlib.util
import json
import os
import re
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fixlib as f
from fixlib import need, pin, sha

FILES=("opening.json","raw.json.gz","result.json")


def base(name):
    f.lock()
    spec=importlib.util.spec_from_file_location("p14_base_"+name,f.PARENT/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def receipt(a,b,unit,attempt):
    if not attempt.startswith("fx"):
        raise ValueError("foreign attempt")
    return base("audit").receipt(a,b,unit,attempt)


def origin(raw):
    t0=raw["t0"][1]
    core=[x for x in raw["api"] if x["b"][1]<t0][-1]["items"]
    init={(x["uid"],x["cid"]) for x in core}
    owner,={x["rs"] for x in core}
    need(len(init)==2,"initial")
    decisions=[json.loads(line) for _,line in raw["operator"] if line.strip().startswith("{")]
    when=next(e["utc_ns"] for e in decisions if e["state"]=="REVOKED")
    req=[json.loads(line) for line in raw["instrument"]["transport.jsonl"].splitlines() if line.strip()]
    patch=[v for v in req if v["method"]=="PATCH" and v["path"].endswith("/deployments/p14-work") and
           not v["failed"] and v["code"]==200 and v["start_ns"]>=when]
    need(patch,"missing-scale")
    scale=min(x["headers_ns"] for x in patch)
    ev=[v for v in req if v["method"]=="POST" and re.search(r"/pods/p14-work-[a-z0-9-]+/eviction$",v["path"]) and v["start_ns"]>=when]
    first=min((v["start_ns"] for v in ev),default=None)
    need(first is None or first>=scale,"order")
    newer={v["uid"] for item in raw["api"] if item["a"][1]>=t0 for v in item["items"]
           if v["uid"] not in {u for u,c in init}}
    related=all(v["rs"]==owner for item in raw["api"] for v in item["items"] if v["uid"] in newer)
    fresh=set()
    resets=set()
    first_linux=[]
    first_pids=set()
    for node,n in raw["nodes"].items():
        for sample in n["frames"]:
            a,b,items,err=sample["linux"]
            if err:
                continue
            for v in items:
                if not v["running"]:
                    continue
                uid,cid=v["uid"],v["cid"]
                pid,ticks=v["init"]
                for proc in v["processes"]:
                    pid1=(proc["pid"],proc["ticks"])==(pid,ticks)
                    need(pid1==(proc["role"]=="pid1")==(proc["namespace_pid"]==1) and proc["ticks"]>0
                         and proc["state"] not in ("X","Z") and cid in proc["leaf"],"pid1")
                    if pid1 and (uid,cid) in init and b[1]<t0-5000000:
                        first_pids.add((uid,cid))
                if (uid,cid) not in init and a[1]>=t0+5000000:
                    if uid in {u for u,c in init}:
                        resets.add((uid,cid))
                    else:
                        fresh.add((uid,cid))
                        first_linux.append([a[1]-5000000-scale,b[1]+5000000-scale])
    need(first_pids==init,"initial-pid")
    return dict(scale_ack_after_decision_ns=scale-when,eviction_calls=len(ev),
        accepted_evictions=sum(200<=v["code"]<300 and not v["failed"] for v in ev),
        first_eviction_after_scale_ns=first-scale if first is not None else None,
        new_api_uids=len(newer),same_replicaset=related if newer else None,
        new_linux_instances=len(fresh),restarts_same_uid=len(resets),
        first_new_linux_after_scale_ns=min(first_linux,default=None))


def barrier(raw):
    original_rs,={p["rs"] for p in [s for s in raw["api"] if s["b"][1]<raw["t0"][1]][-1]["items"]}
    markers=[json.loads(line) for _,line in raw.get("fences",[])]
    need(markers,"no-fence-proof")
    rs_lag=deploy_lag=generation_lag=0
    ready=[]
    for e in markers:
        need(e["Event"]=="trg31_scale_fence" and e["Deployment"]==raw["uids"][0] and
             e["UTC"]>=raw["commit"][1] and type(e["Ready"]) is bool,"fence-identity")
        sets=e["Sets"] or []
        if e["Ready"]:
            need(e["Observed"]==e["Generation"]>0 and original_rs in {v["UID"] for v in sets}
                 and all(v["Desired"]==0 and v["RV"] and v["Generation"]==v["Observed"]>0 for v in sets),"early-evict")
            ready.append(e["UTC"])
        rs_lag+=any((v["Desired"] or 0)>0 for v in sets)
        deploy_lag+=e["Observed"]<e["Generation"]
        generation_lag+=any(v["Observed"]<v["Generation"] for v in sets)
    need(all(x["UTC"]<=y["UTC"] for x,y in zip(markers,markers[1:])),"fence-order")
    calls=[json.loads(line) for line in raw["instrument"]["transport.jsonl"].splitlines() if line.strip()]
    for req in calls:
        if req["method"]=="POST" and req["path"].endswith("/eviction"):
            prior=[x for x in markers if x["UTC"]<=req["start_ns"]]
            need(prior and prior[-1]["Ready"] and prior[-1]["Live"]>0,"evict-without-fence")
    return dict(fence_samples=len(markers),rs_nonzero_samples=rs_lag,deploy_lag_samples=deploy_lag,
                rs_generation_lag_samples=generation_lag,ready_samples=len(ready),
                first_ready_after_commit_ns=min(ready)-raw["commit"][1] if ready else None,
                final_ready=bool(markers[-1]["Ready"] and raw["api"][-1]["applied"]))


def verify(a,b,unit,attempt,operator_sha=None,image_sha=None):
    operator_sha=pin(operator_sha or os.getenv("P14FIX_OPERATOR_SHA"))
    image_sha=pin(image_sha or os.getenv("P14FIX_IMAGE_SHA"))
    old=base("audit")
    o,d,r=old.unpack(a,b,unit,attempt)
    p=d["plan"]
    need(p["version"]==f.STRATUM and p["fixed_binary"]==operator_sha and p["patch"]==f.lock()
        and p["collector_image"]==p["registry"]+"/trg/p14fix@sha256:"+image_sha
        and attempt.startswith("fx") and p["baseline"]!=attempt and p["baseline_raw_sha256"]==f.baseline(unit),
        "lineage")
    need(o["input"]==sha(json.dumps(p,sort_keys=True,separators=(",",":")).encode()) and
         p["scripts"]=={k:sha(v.encode()) for k,v in f.sources(operator_sha).items()},"input")
    # Use the independently supplied build receipt for this isolated module only.
    old.BINARY=operator_sha
    summary=old.verify(a,b,unit,attempt)
    native=base("replay").evaluate(d)
    need(all(sorted(v)==sorted(r[k]) if k=="clock_range_ns" else v==r[k] for k,v in native.items()),"replay")
    summary.update(origin(d))
    summary.update(barrier(d))
    summary.update(stratum=f.STRATUM,baseline_raw_sha256=p["baseline_raw_sha256"],
                   operator_sha256=operator_sha,image_sha256=image_sha)
    summary["replacement_test"]=("FAIL" if summary["new_api_uids"] or summary["new_linux_instances"]
          or summary["restarts_same_uid"] or summary["status"]=="failed" else
          "PASS" if summary["status"]=="ok" and summary["strict"] and summary["final_ready"]
          else "INCONCLUSIVE")
    return summary


def compare(before,copy_before,after,copy_after,unit,original_attempt,fixed_attempt,operator_sha=None,image_sha=None):
    old=base("audit")
    prior=old.verify(before,copy_before,unit,original_attempt)
    _,d,_=old.unpack(before,copy_before,unit,original_attempt)
    _,x,_=old.unpack(after,copy_after,unit,fixed_attempt)
    new=verify(after,copy_after,unit,fixed_attempt,operator_sha,image_sha)
    need(x["plan"]["baseline"]==original_attempt and prior["raw_sha256"]==new["baseline_raw_sha256"]
         and prior["status"]=="failed" and prior["replacements"]>0 and
         d["plan"]["nodes"]==x["plan"]["nodes"] and d["plan"]["registry"]==x["plan"]["registry"],
         "different-origin")
    prior.update(origin(d))
    return dict(before=prior,after=new,unchanged_boot=all(
        d["nodes"][n]["ready"]["boot"]==x["nodes"][n]["ready"]["boot"] for n in d["plan"]["nodes"]))

