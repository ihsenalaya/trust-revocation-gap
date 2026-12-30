"""Recompute the acceptance test from the twelve exported brackets per peer."""
import json
from pathlib import Path
import csv

root = Path(__file__).resolve().parents[1] / "runs/ap202-20261230"
def require(ok):
    if not ok:
        raise ValueError("incoherent AP202 evidence")
x, y, z = [json.loads((root/(p+".json")).read_bytes()) for p in ("clock","collector","independent")]
require(x["sha"] == y["sha"] == z["sha"] and x["copies"] == y["sealed"] == 2)
require(not z["posted"] and not z["attempted"] and z["reason"] == y["error"] == "clock_offset")
roles = set()
with (root/"clocks.csv").open(newline="", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        role = row["role"]
        require(role not in roles)
        roles.add(role)
        q=x["controls"][role]
        for field in ("n","duration_ns","span_ns"):
            require(q[field] == int(row[field]))
        require(q["n"] == 481 and q["duration_ns"] >= 120_000_000_000 and 0 <= q["span_ns"] <= 5_000_000)
        if role=="collector":
            require(row["accepted"]=="" and "offsets_ns" not in q)
            continue
        v=q["offsets_ns"]
        require(len(v)==12 and q["ordered"] and all(a<=b for a,b in v))
        lo,hi=max(a for a,b in v),min(b for a,b in v)
        require(q["intersection_ns"] == [lo,hi] == [int(row[k]) for k in ("relative_lo_ns","relative_hi_ns")])
        ok=-5_000_000<=lo<=hi<=5_000_000
        require(q["accepted"] is ok and row["accepted"]==str(ok).lower() and ok==(role!="client"))
        print(role,lo,hi,ok)
require(roles=={"client","target","witness","collector"})
