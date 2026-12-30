"""Cross-check a verified table and provide the public interval and API counts."""
from pathlib import Path
import csv
import json
import sys
import io


def summarize(table, details):
    entries = list(csv.DictReader(io.StringIO(table)))
    if len(entries) != 9 or len(details["arms"]) != 3:
        raise ValueError("triplet")
    result = []
    for arm in details["arms"]:
        rows = [r for r in entries if r["uid"] == arm["uid"]]
        if [r["priority"] for r in rows] != ["High","Medium","Low"]:
            raise ValueError("priorities")
        base = rows[0]
        if arm["archive_sha256"] != base["archive_sha256"]:
            raise ValueError("archive")
        api = arm["api72"]
        for key in ("total","get","error"):
            if int(base["kubernetes_"+key]) != api[{"error":"errors"}.get(key,key)]:
                raise ValueError("api")
        if api["other_errors"] + api["expected_fault_selector_404"] != api["errors"]:
            raise ValueError("statuses")
        for r in rows:
            c = r["priority"]
            late = [p for p in arm["late"] if p["priority"] == c]
            if len(late) != int(r["over_tau"]) or any(p["gap_ns"] <= p["tau_ns"] for p in late):
                raise ValueError("tau")
            if late and max(p["gap_ns"] for p in late) != int(r["longest_gap_ns"]):
                raise ValueError("max")
            skips = [j for p in late for j in p["intervening"] if j["source_calls"] == 0]
            line = dict(block=base["block"],arm=arm["arm"],priority=c,
                        n_gaps=int(r["gaps"]),n_late=len(late),
                        n_origin_edge=sum(p["origin_edge"] for p in late),
                        n_end_edge=sum(p["end_edge"] for p in late),
                        n_late_with_intermediate_no_get=sum(any(j["source_calls"] == 0 for j in p["intervening"]) for p in late),
                        intermediate_no_get=len(skips),
                        n_requeued_one_second=sum(j["due_after_start_ns"] == 10**9 for j in skips),
                        excess_ns=sum(p["excess_ns"] for p in late),
                        gaps_unclosed=int(r["right_missing"]),
                        expected_404=api["expected_fault_selector_404"] if c=="High" else None,
                        other_errors=api["other_errors"] if c=="High" else None,
                        raw_sha256=arm["archive_sha256"])
            result.append(line)
    if len({r["arm"] for r in result}) != 3:
        raise ValueError("duplicate")
    return result


if __name__ == "__main__":
    data = summarize(Path(sys.argv[1]).read_text(encoding="utf-8-sig"), json.load(sys.stdin))
    writer = csv.DictWriter(sys.stdout,fieldnames=data[0].keys(),lineterminator="\n")
    writer.writeheader()
    writer.writerows(data)
