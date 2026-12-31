"""Rebuild the public comparison. No access to AKS or private storage."""
from pathlib import Path
import csv
import json
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/"p3/cpu"))
import confirm

def verify_timestamps(d,path):
    with path.open(encoding="utf-8",newline="") as f:
        rows=list(csv.DictReader(f))
    if sorted(int(r["slot"]) for r in rows)!=list(range(80)):
        raise ValueError("coverage")
    confirmations=0
    events=[]
    for r in rows:
        if not r["confirmed_ns"]:
            if r["elapsed_ns"] or r["applied_by_60"]!="false":
                raise ValueError("missing")
            continue
        elapsed=int(r["confirmed_ns"])-int(r["source_ns"])
        events.append(int(r["confirmed_ns"]))
        if elapsed<0 or int(r["elapsed_ns"])!=elapsed:
            raise ValueError("origin")
        proven=elapsed+5_000_000<=60_000_000_000
        if r["applied_by_60"]!=str(proven).lower():
            raise ValueError("horizon")
        confirmations+=int(proven)
    if confirmations!=d["individual_by_60"] or max(events,default=None)!=d["latest_confirmation_ns"]:
        raise ValueError("aggregate")

def main():
    writer=csv.writer(sys.stdout,lineterminator="\n")
    writer.writerow(["unit","version","n","api_10s","api_60s","channels_60s","stable","cpu_seconds","rss_bytes",
        "queue_median_ns","convergence_ns","latest_confirmation_ns","api_requests","initial_409","retries","result_sha256","comparison"])
    for n in (15,17):
        current=json.loads((HERE/f"rank{n}.json").read_bytes())
        pair=confirm.comparison(current)
        for version in ("retry","cpu"):
            directory=HERE.parent/version
            d=json.loads((directory/f"rank{n}.json").read_bytes())
            verify_timestamps(d,directory/f"times{n}.csv")
            writer.writerow([d["unit"],version,d["size"],d["by_horizon"]["10"],d["by_horizon"]["60"],d["individual_by_60"],d["stable"],
                           d["cpu_seconds"],d["peak_rss"],d["queue_median_ns"],d["convergence_ns"],d["latest_confirmation_ns"],
                           d["transport_requests"],d["initial_409"],d["retry_dispatches"],d["result_sha256"],pair["verdict"]])
if __name__=="__main__":
    main()
