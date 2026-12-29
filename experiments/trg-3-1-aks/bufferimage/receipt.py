#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent arithmetic and lineage checks over the private qualification log."""
import json
import re
import sys

G = 1 << 30


def check(ok):
    if not ok:
        raise ValueError("unverified")


def verify(r):
    check(r["schema"] == "trg.aks.buffer/1" and r["passed"] is True)
    check(re.fullmatch(r"[a-f0-9]{40}", r["commit"]) and re.fullmatch(r"sha256:[a-f0-9]{64}", r["image_digest"]))
    ids = r["before_ids"]
    check(ids == r["after_ids"] and len(set(ids)) == len(ids) == 4)
    check(all(re.fullmatch("[a-f0-9]{64}", x) for x in ids + [r["pod_uid_sha256"]]))
    a, b = r["before"], r["after"]
    req, done = r["requested"], r["expanded"]
    check(r["start_utc_ns"] <= a["observed_utc_ns"] <= req["sample_ns"] < done["sample_ns"]
          <= b["observed_utc_ns"] <= r["pressure"]["stop"]["at_ns"] <= r["end_utc_ns"])
    for row, gib in [(a, 128), (b, 256)]:
        check(row["disk_key_sha256"] == ids[3] and row["pvc_uid_sha256"] == ids[1])
        check(row["passed"] is True and row["access"] == "ReadWriteOnce" and row["reclaim_policy"] == "Retain"
              and row["storage_class"] == "trg-standard-retain" and row["driver"] == "disk.csi.azure.com"
              and row["sku_parameter"] == "StandardSSD_LRS" and row["expandable"] is True
              and row["requested_gib"] == row["bound_gib"] == gib and row["nodes"] > 0
              and row["disk_pressure"] == 0 and row["write_read_bytes"] == 65536 and row["io_ns"] > 0)
        check(gib * G * 9 <= 10 * row["total"] <= gib * G * 10 and 0 <= 5 * row["used"] < 3 * row["total"])
    check(a["total"] == req["total"] < done["total"] == b["total"])
    check(req["claim"] == done["claim"] == "trg-buffer" and req["pv_hash"] == done["pv_hash"]
          and req["boot"] == done["boot"] and req["mono"] < done["mono"] and r["polls"] > 0)
    check(0 < r["initial_peak_bps"] < r["synthetic_peak_bps"] and r["largest_bytes"] > 0)
    initial = max(64 * G, 2 * r["largest_bytes"] + 3600 * r["initial_peak_bps"])
    check(10 * initial <= 7 * 128 * G)
    forecast = req["used"] + r["largest_bytes"] + 3600 * r["synthetic_peak_bps"]
    check(req["growth_bps"] == 0 and forecast == req["projected_bytes"] and 4 * forecast >= 3 * req["total"])
    check(req["critical"] and req["hold_next"] and req["mode"] == "resize" and req["current_gib"] == 128
          and req["resize_requested_gib"] == req["target_gib"] == 256 and 10 * forecast <= 7 * 256 * G)
    check(done["expanded_gib"] == done["current_gib"] == 256 and done["flush_read_ns"] > 0
          and not done["hold_next"] and done["mode"] == "continue")
    p = r["pressure"]
    check(p["mode"] == "protect" and p["stop"]["reason"] == "capacity" and p["stop"]["active"] is True
          and p["api_requests"] == 0 and p["total"] == b["total"] and p["used_real"] * 5 < p["total"] * 3
          and p["used_injected"] == (85 * p["total"] + 99) // 100 and p["incomplete"] == "incomplete"
          and p["producer_blocked"] is True and r["reader_process"] is True)
    return dict(verified=True, physical_resize=True, before_bytes=a["total"], after_bytes=b["total"],
                elapsed_ms=r["elapsed_ms"], disk_key_sha256=ids[3], synthetic_projection=True,
                simulated_85_percent=True, producer_blocked=True, restart_scope="reader_process",
                arm_encryption_observed=False, commit=r["commit"], image_digest=r["image_digest"])


def read_log(stream):
    docs = [json.loads(line) for line in stream if line.strip()]
    if len(docs) == 3:
        check([x["stage"] for x in docs[:2]] == ["before", "resize_requested"])
        check(docs[0]["total"] == docs[-1]["before"]["total"] and docs[0]["requested_gib"] == 128)
        check(docs[1]["at_ns"] == docs[-1]["requested"]["sample_ns"] and docs[1]["target_gib"] == 256)
    else:
        check(len(docs) == 1)
    return verify(docs[-1])


if __name__ == "__main__":
    try:
        summary = read_log(sys.stdin)
        if len(sys.argv) == 3:
            check(summary["commit"] == sys.argv[1] and summary["image_digest"] == sys.argv[2])
        else:
            check(len(sys.argv) == 1)
        print(json.dumps(summary, sort_keys=True))
    except Exception:
        sys.exit("unconfirmed_buffer_receipt")
