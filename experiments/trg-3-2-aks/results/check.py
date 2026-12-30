"""Cross-check public summaries only. Does not authenticate private evidence."""
from pathlib import Path
import csv
import hashlib
import json
import re

base = Path(__file__).resolve().parent

def require(v, label):
    if not v:
        raise ValueError(label)

def data(name):
    return json.loads((base / name).read_bytes())

def rows(name, n):
    with (base / name).open(encoding="utf-8-sig", newline="") as f:
        out = list(csv.DictReader(f))
    require(len(out) == len({x["unit"] for x in out}) == n, name)
    return out

def check():
    for line in (base / "SHA256SUMS").read_text().splitlines():
        expected, file = line.split("  ")
        require(re.fullmatch(r"[a-z0-9A-Z._-]+", file) and
                hashlib.sha256((base / file).read_bytes()).hexdigest() == expected, file)
    seen = set()
    def proof(h):
        require(re.fullmatch("[a-f0-9]{64}", h) and h not in seen, "archive")
        seen.add(h)
    p3 = rows("p3.csv", 4)
    for i, unit, r in zip([13,15,17,20],
            ["01-80-4","01-80-1","02-80-1","02-80-2"], p3):
        q = data(f"p3-r{i}.json")
        require(r["unit"] == q["unit"] == "p3-"+unit, unit)
        require(q["size"] == q["valid_at_barrier"] == int(r["targets"]) == 80,unit)
        for k, v in {"channel_60_proven":"channel_confirmed_by_60",
                     "final_channel_applied_32":"final_channel_applied",
                     "http201":"initial_201","confirmed201":"initial_201_confirmed",
                     "http409":"initial_409","applied409":"initial_409_applied_at_end",
                     "early_read_end_ns":"early_read_end_ns",
                     "final_read_end_ns":"channel_read_end_ns"}.items():
            require(int(r[k]) == q[v], k)
        require(q["clock_allowance_ns"] == 5000000 and q["early_read_end_ns"]+5000000 <= 60000000000
                < q["channel_read_end_ns"], "read timing")
        require(q["by_horizon"]["60"] == int(r["api_60"]) and
                str(q["both_by_60_proven"]) == r["criterion"] and
                q["raw_sha256"] == r["raw_32"], unit)
        proof(r["raw_32"])
    p14 = rows("p14.csv", 9)
    units = {f"p1-long-{i:02}" for i in [1,2,4,5,6,7]} | {"p4-b01-default","p4-b05-sigterm","p4-b11-grace0"}
    require({r["unit"] for r in p14} == units,"P14 scope")
    for r in p14:
        v = data("p14-"+r["unit"]+".json")
        require(r["unit"] == v["unit"] and r["raw_32"] == v["raw_sha256"]
                and r["raw_31"] == v["baseline_raw_sha256"] and r["replacement_test"] == v["replacement_test"]
                and v["linux_confirm_ns"] == [int(r[k]) for k in ("linux_lo_ns","linux_hi_ns")]
                and int(r["replacements_32"]) == v["replacements"] and v["strict"],r["unit"])
        proof(r["raw_32"])
    one,last=data("restart.json"),data("restart3.json")
    require(one["restart_test"] == "INCONCLUSIVE" and last["retry_of"]=="v32restart02"
            and last["restart_test"]=="PASS" and last["clock_joined"]
            and last["stale_gets"]==last["completed_loops"]==last["journal_after_fence"]
            and not last["counts_towards_p14"],"restart")
    for side in ("a","b"):
        for n in (1,2):
            v=data(f"../kernel/trg32-leaf-{side}-0{n}.json")
            require(v["copies"]==2 and v["qualified"]==(n==2),"leaf")
            proof(v["archive_sha256"])
    total, late, witness, targeted = 0,0,0,0
    for i in (1,2):
        v=data(f"trg32-tcp-a-0{i}.json")
        proof(v["backup_sha256"])
        require(v["copies"]==2 and v["verdict"]=="PASS" and not v["failures"] and not v["gaps"]
                and v["kind"]=="isolated-leaf-31-no-controller","tcp")
        require(set(v["streams"]) == {a+"_"+b for a in ("control","in","out") for b in ("keep","new")},"flows")
        for key,d in v["streams"].items():
            require(d["observed"] == d["planned"] == 40,key)
            total += d["observed"]
            if key.startswith("control"):
                require(d["ok"]==40,key)
                witness+=d["ok"]
            else:
                late+=len(d["delayed_deliveries_after_restore"])
                targeted+=d["timeout_or_denial_inside_window"]
    print(json.dumps(dict(p14=len(p14),p3=len(p3),p3_met=sum(r["criterion"]=="True" for r in p3),
        api60=sum(int(r["api_60"]) for r in p3),channel60=sum(int(r["channel_60_proven"]) for r in p3),
        final=sum(int(r["final_channel_applied_32"]) for r in p3),tcp_total=total,controls_ok=witness,
        timeout_or_denial=targeted,delayed_after_restore=late),sort_keys=True))

if __name__=="__main__":
    check()
