"""Audit-only plan for an enrolled HC arm. No additional limiter on the source."""
import json
import os
from pathlib import Path
from src import p5

def inventory(atas, ns, pair, strategy):
    if (ns != {"Adaptive": "trg31-hc-a", "PeriodicUniform": "trg31-hc-u"}[strategy]
        or set(atas) != set(p5.SLOTS) or pair["budget_cpm"] not in (120, 180)):
        raise ValueError("multi_targets")
    rank = p5.plan(accelerated=True).index(pair) + 1
    tag = f"r{rank:02d}"
    targets = []
    for slot, cls in p5.SLOTS.items():
        a = atas[slot]
        s = a["spec"]
        source = s["sources"][0]
        base = p5.settings(pair["budget_cpm"], strategy, s["criticality"])
        if (any(s[k]!=v for k,v in base.items()) or s["workload"]["namespace"] != ns
            or a["metadata"]["namespace"] != ns or s["workload"]["name"] != "p5-" + slot
            or s["workload"]["kind"] != "Deployment" or s["criticality"] != cls
            or a["metadata"]["name"] != f"p5-{tag}-{slot}"
            or a["metadata"]["labels"]["trg31.io/rank"] != tag
            or a["metadata"]["labels"]["trg.campaign/id"] != "trg31-hc"
            or a["metadata"]["labels"]["trg.campaign/slot"] != slot):
            raise ValueError("multi_inventory")
        targets.append(dict(namespace=ns, assessment=a["metadata"]["name"],
            workload=s["workload"]["name"], image=s["artifactRef"],criticality=s["criticality"],
            degradedSeconds=int(source["degradedCeiling"][:-1]),
            untrustedSeconds=int(source["untrustedCeiling"][:-1])))
    if len({t["image"].split("@")[-1] for t in targets}) != 12:
        raise ValueError("multi_duplicates")
    return dict(version=1, mode="native", action="audit", strategy=strategy,
                tauSeconds=int(base["stalenessBudget"][:-1]), budgetPerMinute=pair["budget_cpm"],
                kubeQPS=20, kubeBurst=30, targets=targets)

def runtime(a,ns,pair,strategy):
    if (len(set(a.uids.values())) != 12 or set(a.uids) != set(p5.SLOTS)
        or a.phase != "prepared" or a.pair != pair or a.namespace != ns or a.strategy != strategy
        or a.cmname != f"trustgap-controlled-evidence-r{a.rank:02d}"
        or a.cfg.get("immutable") is not True or not a.config["uid"]):
        raise ValueError("multi_enrollment")
    data=inventory(a.atas_expected,ns,pair,strategy)
    path=Path(a.path).resolve()/"multi.json"
    with path.open("xb") as h:
        h.write(json.dumps(data,sort_keys=True,separators=(",",":")).encode())
        h.flush()
        os.fsync(h.fileno())
    return dict(TRG31_PLAN=str(path),TRG31_BACKEND="B",TRG31_CILIUM="0")

