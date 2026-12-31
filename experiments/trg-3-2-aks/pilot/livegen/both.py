"""Recheck both source archives before summarizing coverage, not just two summaries."""
from pathlib import Path
import argparse
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import replay
def combine(a,b):
    replay.need(a["run"]!=b["run"] and a["cluster_sha256"]==b["cluster_sha256"] and
                a["node_sha256"]!=b["node_sha256"] and a["boot_sha256"]!=b["boot_sha256"] and
                a["manifest_sha256"]!=b["manifest_sha256"],"two_nodes")
    checks=[dict(run=r["run"],**obs) for r in (a,b) for obs in r["observations"] if obs["round"]==3]
    replay.need(len(checks)==4,"directions")
    return dict(verdict=("PASS" if a["verdict"]==b["verdict"]=="PASS" else "FAIL"),
         count_directions=4,count_nodes=2,scope="intra_node_signed_lab_journal",
         accepted_current=sum(row["verdicts"][-1]=="accepted" and row["rtt_upper_ns"]<replay.LIMIT for row in checks),
         refused_old=sum(row["verdicts"][0]=="stale_generation" for row in checks),
         min_lease_margin_ns=min(row["lease_remaining_ns"] for row in checks),
         min_frame_margin_ns=min(row["frame_remaining_at_verdict_ns"] for row in checks),
         max_rtt_upper_ns=max(row["rtt_upper_ns"] for row in checks),results=[a,b])
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--digest",required=True)
    p.add_argument("--archive",required=True,nargs=2,action="append",metavar=("DIR","PIN"))
    a=p.parse_args()
    try:
        replay.need(len(a.archive)==2,"archive_count")
        result=combine(*(replay.check_bundle(Path(root),pin,a.digest) for root,pin in a.archive))
    except Exception:
        print(json.dumps(dict(verdict="INCONCLUSIVE",reason="evidence_or_distinctness")))
        sys.exit(3)
    print(json.dumps(result,separators=(",",":")))
    sys.exit(0 if result["verdict"]=="PASS" else 2)
