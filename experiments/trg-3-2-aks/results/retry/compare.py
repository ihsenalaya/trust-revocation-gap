"""Cross-check only supplementary AKS waves. No imputation for an absent proof."""
import csv
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
pins = json.loads((ROOT / "p3/confirmation/build.json").read_bytes())
rows = []
for rank, unit in [(15,"p3-01-80-1"), (17,"p3-02-80-1")]:
    f = HERE / f"rank{rank}.json"
    if not f.exists():
        continue
    a = json.loads((HERE.parent / f"p3-r{rank}.json").read_bytes())
    b = json.loads(f.read_bytes())
    if not (a["unit"] == b["unit"] == unit and a["workers"] == b["workers"] == 1
            and b["operator_sha256"] == pins["operator"] and b["image_digest"] == pins["image"]
            and b["scientific_replay"] and b["verified_backup"] and b["cleanup_reported"]
            and a["size"] == b["size"] == b["valid_at_barrier"] == 80
            and b["additional_primary_units"] == 0):
        raise SystemExit("unmatched or incomplete proof")
    row = dict(unit=unit, targets=b["size"], workers=1, api_before=a["by_horizon"]["60"],
               api_after=b["by_horizon"]["60"], channel_early_before=a["channel_confirmed_by_60"],
               channel_early_after=b["channel_confirmed_by_60"], channel_second_after=b["list597_by_60"],
               channel_individual_after=b["individual_by_60"], both_after=b["individual_both_by_60"],
               retry_dispatches=b["retry_dispatches"], retry_success=b["retry_succeeded"],
               retry_max_wait_ns=b["retry_max_wait_ns"], latest_confirmation_ns=b["latest_confirmation_ns"])
    for key in ("final_channel_applied","initial_201","initial_201_confirmed","initial_409",
                "initial_409_applied_at_end","convergence_ns","queue_median_ns","queue_max_ns",
                "transport_requests","cpu_seconds","peak_rss"):
        row[key+"_before"], row[key+"_after"] = a[key], b[key]
        row[key+"_delta"] = None if None in (a[key],b[key]) else b[key]-a[key]
    row.update(old_raw=a["raw_sha256"],new_raw=b["raw_sha256"])
    rows.append(row)
if not rows:
    raise SystemExit("no sealed wave")
writer = csv.DictWriter(sys.stdout, list(rows[0]), lineterminator="\n")
writer.writeheader()
writer.writerows(rows)
