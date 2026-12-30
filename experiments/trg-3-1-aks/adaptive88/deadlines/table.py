"""Print a long-form CSV from complete verified arms only.
Each arm's CPU, RSS, transport and global GET totals appear only once.
"""
import csv
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from layout import MATRIX,FAMILY,layout,need


def rows(report):
    name=report["run"]
    planned=layout(report["block"],int(name[-2:]))
    need(report["contract"]==FAMILY and report["copies"]==2 and report["main_series"] is False
         and report["clock_span_ns"]<=5000000 and report["pre_count"]==481 and
         all(report[k]==planned[k] for k in ("budget","run","delay_ns")) and
         len(report["arms"])==1 and report["seconds"]==72,"pair")
    for pos,(x,expected) in enumerate(zip(report["arms"],planned["items"]),1):
        need(x["verified"] is True and x["uid"]==expected["uid"] and x["arm"]==expected["arm"] and
             x["operator_sha256"]==expected["binary"] and x["detections"]+x["censored"]==12 and
             x["overhead"]["source_get"]==x["costs"]["nominal"]["gets"]==
             sum(r["gets"] for r in x["classes"].values()),"arm")
        for level in ("High","Medium","Low"):
            c=x["classes"][level]
            need(c["n"]==4 and c["detected"]+c["censored"]==4 and 0<=c["over_tau"]<=c["gaps"],"class")
            out=dict(block=report["block"],budget=report["budget"],delay_ns=report["delay_ns"],order=pos,
                arm=x["arm"],uid=x["uid"],stimulus=report["source_pair"],priority=level,
                tau_s=c["tau_s"],period_ns=x["multi"]["timing"]["periods_ns"][level],
                withdrawals=c["n"],detected=c["detected"],censored=c["censored"],
                by10=c["horizons"]["10"]["by"],after10=c["horizons"]["10"]["later"],
                unknown10=c["horizons"]["10"]["unknown"],source_get_class=c["gets"],
                gaps=c["gaps"],over_tau=c["over_tau"],right_missing=c["right_missing"],
                longest_gap_ns=c["max_gap_ns"])
            out["median_detected_lo_ns"],out["median_detected_hi_ns"]=c["median_detected_ns"] or [None,None]
            out["rmst30_lo_ns"],out["rmst30_hi_ns"]=c["mean_restricted_30s_ns"]
            m=x["multi"]
            need(m["workers"]==expected["workers"] and m["traffic"]["arrivals_72s"]==x["overhead"]["source_get"],"traffic")
            extras=dict(x["overhead"],**m["traffic"],workers=m["workers"],peak_jobs_72s=m["peak_jobs_72s"],
                        wait_median_ns=m["wait_median_ns"],max_wait_ns=m["max_wait_ns"],counter_delta=x["costs"]["counter_delta"],
                        between_get=x["costs"]["between"]["gets"],clock_span_ns=report["clock_span_ns"],
                        deployment_sha256=report["spec_sha256"],archive_sha256=x["archive_sha256"],
                        arm_result_sha256=x["result_sha256"])
            out["eligibility_ns"]=out.pop("period_ns")
            out["minimum_slots"]={"High":9,"Medium":11,"Low":14}[level]
            out["maximum_slots"]={"High":11,"Medium":14,"Low":14}[level]
            out.update({k:v if level=="High" else None for k,v in extras.items()})
            yield out


if __name__=="__main__":
    reports=[json.loads(Path(p).read_bytes()) for p in sys.argv[1:]]
    need(reports and len({r["block"] for r in reports})==len(reports),"missing or duplicate")
    data=[row for r in sorted(reports,key=lambda r:list(MATRIX).index(r["block"])) for row in rows(r)]
    wr=csv.DictWriter(sys.stdout,fieldnames=list(data[0]),lineterminator="\n")
    wr.writeheader()
    wr.writerows(data)
