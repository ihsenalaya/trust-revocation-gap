"""Recompute interval maxima over the four withdrawals from verified review.py projections."""
import csv
import json
from pathlib import Path
from statistics import median
import sys

HOME = Path(__file__).resolve().parent


def compute(paths):
    rows = []
    seen = set()
    for path in paths:
        doc = json.loads(Path(path).read_bytes())
        budget = doc["budget"]
        if budget not in (120, 180) or doc["copies"] != 2 or doc["seconds"] != 72 or doc["main_series"]:
            raise ValueError("coverage")
        for arm in doc["arms"]:
            label = arm["arm"]
            if (label, budget) in seen or label not in ("A88B-1", "A88B-4", "A88C-4"):
                raise ValueError("duplicate or unplanned condition")
            seen.add((label, budget))
            root = HOME if label == "A88C-4" else HOME.parent / "saturation"
            with (root / f"s{budget}.csv").open(newline="", encoding="utf-8") as fh:
                src = [r for r in csv.DictReader(fh) if r["arm"] == label]
            if len(src) != 3 or src[0]["archive_sha256"] != arm["archive_sha256"] or src[0]["arm_result_sha256"] != arm["result_sha256"]:
                raise ValueError("arm receipt")
            if len(arm["events"]) != 12 or not arm["verified"]:
                raise ValueError("events")
            for priority in ("High", "Medium", "Low"):
                row, = [r for r in src if r["priority"] == priority]
                delays = [arm["events"][f"{priority.lower()}-{i}"]["api_ns"] for i in range(1,5)]
                if int(row["censored"]) != 0 or int(row["detected"]) != 4 or any(
                    not d or len(d) != 2 or not (0 <= d[0] <= d[1]) for d in delays
                ):
                    raise ValueError("maximum not identifiable")
                for i, key in enumerate(("lo","hi")):
                    if median(d[i] for d in delays) != float(row[f"median_detected_{key}_ns"]):
                        raise ValueError("median mismatch")
                rows.append(dict(budget=budget, arm=label, priority=priority, n=len(delays),
                                 max_detect_lo_ns=max(d[0] for d in delays),
                                 max_detect_hi_ns=max(d[1] for d in delays),
                                 events_api_ns=json.dumps(delays, separators=(",",":")),
                                 archive_sha256=arm["archive_sha256"]))
    if len(rows) != 18:
        raise ValueError("incomplete")
    return rows


if __name__ == "__main__":
    data = compute(sys.argv[1:])
    writer = csv.DictWriter(sys.stdout, fieldnames=data[0].keys(), lineterminator="\n")
    writer.writeheader()
    writer.writerows(data)
