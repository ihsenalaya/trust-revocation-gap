"""Recompute the H05-D diagnosis from its already independently reviewed report.
This is a check on a frozen summary, not a second replay of its private archives.
"""
import json
from hashlib import sha256
from pathlib import Path
import sys

PIN="811e1463b26ee490f44c03f34189ca54fbbd1557561d59585cb99db80b541e96"
SEC=10**9

def require(test):
    if not test:
        raise ValueError("unexpected D h05 evidence")

def diagnostic(doc):
    require(doc["block"]=="h05" and doc["run"]=="a32d-h05-01" and
            doc["contract"]=="adaptive32d-hg-v1" and doc["main_series"] is False
            and doc["source_pair"]=="p5v3-180-26" and doc["pre_count"]==481 and
            doc["copies"]==2 and doc["clock_span_ns"]<=5000000 and doc["seconds"]==72)
    arm,=doc["arms"]
    require(arm["verified"] is True and arm["measurement"]=="ok" and arm["arm"]=="A88D"
            and arm["same_process"] and not arm["process_start_changed"])
    budget=doc["budget"]
    metrics=arm["overhead"]
    counts=arm["costs"]["nominal"]
    require(budget==180 and counts["gets"]==counts["get_completions"]==counts["distinct_request_ids"]
            ==metrics["source_get"]==sum(c["gets"] for c in arm["classes"].values())
            and counts["source_errors"]==0 and metrics["kubernetes_other_errors"]==0)
    require(metrics["trace_get"]==arm["multi"]["dispatch_results"]["ok"]==arm["reads"])
    require(metrics["peak_get_60s"]<=metrics["trace_peak_60s"]<=budget and
            counts["gets"]<=metrics["trace_peak_72s"]<=budget*6//5)
    timing=arm["multi"]["timing"]
    require(timing["anchor"]=="start" and timing["tau_ns"]==6*SEC)
    for cls in ("Low","Medium","High"):
        c,t=arm["classes"][cls],timing["classes"][cls]
        require(c["censored"]==c["right_missing"]==0 and c["detected"]==4 and
                c["gaps"]==t["n"]==t["matched"]==t["one_read"]==t["expected_anchor"]==t["due_reused"]
                and c["max_gap_ns"]==t["gap_ns"]["max"]
                and c["over_tau"]==t["over_tau"]==(2 if cls=="Low" else 0))
    low=timing["classes"]["Low"]
    tau=timing["tau_ns"]
    late=low["late_breakdown"]
    require(late["late"]==late["matched_late"]==2 and
            late["intervals"]==low["n"] and late["right_censored"]==late["unmatched_late"]==0 and
            late["period_minus_tau_ns"]==(timing["periods_ns"]["Low"]-tau)*2)
    fixed=sum(late[k] for k in ("period_minus_tau_ns","wait_ns","work_added_ns","delta_get_ns"))
    for a,b in (("lo","hi"),("hi","lo")):
        require(fixed+late["delta_pre_get_"+a+"_ns"]+late["dispatch_residual_"+b+"_ns"]==late["excess_ns"])
    worst=low["gap_ns"]["max"]
    second=2*tau+late["excess_ns"]-worst
    require(tau<second<=worst)
    return dict(block=doc["block"],budget=budget,gaps=low["n"],late=late["late"],
                late_intervals_ns=[second,worst],late_totals=late,
                observed_extra_over_period_ns=worst-timing["periods_ns"]["Low"],
                source_get=counts["gets"],trace_get=metrics["trace_get"],
                trace_peak_60s=metrics["trace_peak_60s"],trace_peak_72s=metrics["trace_peak_72s"],
                kubernetes_total=metrics["kubernetes_total"],
                kubernetes_expected_404=metrics["kubernetes_expected_fault_selector_404"])

def read(path):
    raw=Path(path).read_bytes()
    require(sha256(raw).hexdigest()==PIN)
    return diagnostic(json.loads(raw))

if __name__=="__main__":
    print(json.dumps(read(sys.argv[1]),sort_keys=True,allow_nan=False))
