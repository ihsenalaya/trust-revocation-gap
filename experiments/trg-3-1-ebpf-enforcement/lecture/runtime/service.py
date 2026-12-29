"""Extraction limitée de réponses utiles depuis les journaux appariés de D/E."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verifier"))
import verify as v


def responses(d,src,seal):
    p=d["plan"]
    b=v.Bundle(src,seal)
    v.need(b.trusted and b.pins,"network_seal")
    plan=v.plan_ok(v.parse(b.load("plan.json")))
    v.need(all(plan[k]==p[k] for k in ("namespace","run","backend","image","assessment_uid","workload_uid"))
           and p["generation"]>=plan["generation"],"network_identity")
    peer=plan["peers"]["target"]
    v.need(any(x["uid"]==peer["uid"] and x["name"]==peer["name"] and r["node"]==peer["node"]
               for r in d["frames"] if r["stream"]=="cri" for x in r["items"]),"network_target")
    clk=v.Clock()
    logs={role:v.journal(b.load(role+".jsonl"),plan,role,clk) for role in v.ROLES}
    v.need(all(rows[0]["data"]["boot"]==p["boot"] for rows in logs.values()),"network_boot")
    traces=v.probe_trace(plan,logs,clk)
    clk.check()
    v.need(plan["start_ns"]<p["t0_lo"]<=p["t0_hi"]<plan["start_ns"]+plan["duration_s"]*v.NS,"network_window")
    z=[t for t in traces if t["dst"]=="target"]
    after=[t for t in z if t["attempt_ns"]>p["t0_hi"]+v.EPS]
    replies=[t for t in after if t["reply_ns"] is not None and t["responded_ns"]>p["t0_hi"]+v.EPS]
    return dict(is_new_uid=peer["uid"] not in {x["uid"] for x in p["initial"]},
                baseline=sum(t["outcome"]=="ok" and t["reply_ns"]<p["t0_lo"]-v.EPS for t in z),
                attempts_after=len(after),paired_replies_after=len(replies),
                on_time=sum(t["outcome"]=="ok" for t in replies),
                late=sum(t["outcome"]!="ok" for t in replies),
                last_reply=max((t["reply_ns"] for t in replies),default=None),
                witness_failures=sum(t["outcome"]!="ok" for t in traces if "witness" in (t["src"],t["dst"])),
                cessation="unestablished",policy_effect="unestablished")
