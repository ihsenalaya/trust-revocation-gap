"""Summarize six E reports after private two-replica replay. No cluster access."""
import argparse
import json
from pathlib import Path
import tempfile
import sys
import re
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import prepare

def check(ok,why):
    if not ok: raise ValueError(why)

def summarize(docs,digest):
    check(re.fullmatch(r"sha256:[0-9a-f]{64}",digest),"digest")
    check([d["block"] for d in docs]==[f"h{i:02}" for i in range(5,11)],"need exactly h05..h10 in order")
    check(len({d["revision"] for d in docs})==1 and re.fullmatch(r"[a-f0-9]{40}",docs[0]["revision"]),"revision")
    seen=set()
    out=[]
    for d in docs:
        b=d["budget"]
        check(b==(120 if d["block"] in ("h07","h09") else 180) and d["operator_image"]==digest
              and d["copies"]==2 and d["main_series"] is False and d["contract"]=="adaptive32e-hg-v1"
              and d["seconds"]==72 and d["pre_count"]==481 and 0<=d["clock_span_ns"]<=5000000,"layout")
        a,=d["arms"]
        check(a["arm"]=="A88E" and a["verified"] is True and a["operator_sha256"]==prepare.binary and
              a["same_process"] and not a["process_start_changed"],"operator")
        for h in (a["archive_sha256"],d["result_sha256"]):
            check(re.fullmatch("[0-9a-f]{64}",h) and h not in seen,"identity")
            seen.add(h)
        m=a["overhead"]
        x=a["classes"]
        check(set(x)=={"High","Medium","Low"},"classes")
        for level,z in x.items():
            t=a["multi"]["timing"]["classes"][level]
            check(z["gaps"]>0 and z["tau_s"]==1080//b and
                  (t["matched"]<t["n"] or z["max_gap_ns"]==t["gap_ns"]["max"]) and
                  (z["max_gap_ns"]>z["tau_s"]*10**9)==(z["over_tau"]>0),"gaps")
        check(0<m["source_get"]<=m["trace_peak_72s"]<=m["trace_get"]==a["reads"],"reads")
        out.append(dict(block=d["block"],run=d["run"],budget=b,
                        low_gaps=x["Low"]["gaps"],low_late=x["Low"]["over_tau"],
                        late_by_class={k:z["over_tau"] for k,z in x.items()},
                        total_gaps=sum(z["gaps"] for z in x.values()),
                        timing_unmatched=sum(t["n"]-t["matched"] for t in a["multi"]["timing"]["classes"].values()),
                        total_late=sum(z["over_tau"] for z in x.values()),
                        right_missing=sum(z["right_missing"] for z in x.values()),
                        detected=a["detections"],censored=a["censored"],
                        nominal_get=m["source_get"],peak_60=m["trace_peak_60s"],
                        peak_72=m["trace_peak_72s"],both_caps=m["trace_peak_60s"]<=b and m["trace_peak_72s"]<=b*6//5,
                        kubernetes_total=m["kubernetes_total"],kubernetes_other_errors=m["kubernetes_other_errors"],
                        cpu_s=m["cpu_s"],rss_end_bytes=m["rss_end_bytes"]))
    return {"series":"adaptive32e-hg-v1","historical_units_added":0,"blocks":out}

def main(args):
    with tempfile.TemporaryDirectory() as work:
        dest=Path(work)/"private"
        prepare.make(args.aks_root,dest,args.digest)
        sys.path.insert(0,str(dest))
        import compare,review,table
        check(len(list(compare.rows(args.reports,args.aks_root,review,table)))==18,"matrix")
        return summarize([json.loads(r.read_bytes()) for r in args.reports],args.digest)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,required=True)
    p.add_argument("--digest",required=True)
    p.add_argument("reports",type=Path,nargs=6)
    print(json.dumps(main(p.parse_args()),allow_nan=False,sort_keys=True))
