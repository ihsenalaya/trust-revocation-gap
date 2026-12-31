"""Cross-check published aggregates. A private replay is needed to authenticate the underlying evidence."""
from pathlib import Path
import csv
import hashlib
import json
import subprocess
import sys

BASE = Path(__file__).resolve().parent
def need(test, message):
    if not test:
        raise ValueError(message)

def read(rel):
    return json.loads((BASE / rel).read_bytes())

def rows(rel):
    with (BASE / rel).open(encoding="utf-8",newline="") as src:
        return list(csv.DictReader(src))

def verify():
    hashes = []
    for line in (BASE / "SHA256SUMS_32R").read_text(encoding="ascii").splitlines():
        h, name = line.split("  ",1)
        path = (BASE/name).resolve()
        need(BASE in path.parents and name not in hashes and len(h)==64,"scope")
        need(hashlib.sha256(path.read_bytes()).hexdigest()==h,name)
        hashes.append(name)
    for sub in ("retry","generation"):
        folder = BASE / sub
        doc = subprocess.check_output([sys.executable,"-I","-B",str(folder / "compare.py")])
        need(doc.replace(b"\r\n",b"\n")== (folder / "comparison.csv").read_bytes(),sub)
    total=0
    for rank in (15,17):
        r=read(f"retry/rank{rank}.json")
        t=rows(f"retry/times{rank}.csv")
        need(len(t)==r["size"]==r["valid_at_barrier"]==80,"size")
        times=[]
        for i,row in enumerate(t):
            need(i==int(row["slot"]),"slot")
            value=row["confirmed_ns"]
            if value:
                d=int(value)-int(row["source_ns"])
                need(d==int(row["elapsed_ns"]) and (d+5000000<=60000000000)==(row["applied_by_60"]=="true"),"deadline")
                times.append(int(value))
            else:
                need(row["elapsed_ns"]=="" and row["applied_by_60"]=="false","missing")
        need(r["latest_confirmation_ns"]==max(times,default=None) and len(times)==r["individual_final_links"],"confirmations")
        need(r["individual_by_60"]==sum(a["applied_by_60"]=="true" for a in t),"counts")
        need(r["retry_dispatches"]>=r["retry_succeeded"] and r["initial_409"]>=r["initial_409_applied_at_end"],"retry counts")
        total+=int(r["individual_both_by_60"])
    data=rows("generation/comparison.csv")
    need(len(data)==len({(r["flow"],r["node_position"],r["version"]) for r in data})==24,"streams")
    delayed={}
    for version in ("tcp","gen"):
        delayed[version]=sum(int(r["sent_during_deny_delivered_after_restore"]) for r in data
                             if r["version"]==version and r["flow"] in ("in_keep","out_keep"))
    controls=tests=executed=0
    for i in ("01","02"):
        d=read(f"generation/trg32-gen-a-{i}.json")
        need(d["copies"]==2 and d["exit"]==0 and not d["gaps"] and not d["failures"],"coverage")
        need(sum(f["observed"] for f in d["streams"].values())==240,"slots")
        for a in d["stale_challenges"].values():
            tests+=1
            executed+=int(a["executed"])
        for attr,k in (("received","server_received"),("executed","server_executed")):
            n=sum(s[attr] for s in d["operations_including_challenges"].values())
            challenges=d["stale_challenges"].values()
            need(n==sum(v[k] for v in d["streams"].values())+sum(1 if attr=="received" else int(a["executed"]) for a in challenges),"operations")
        controls+=sum(d["streams"][f]["ok"] for f in ("control_new","control_keep"))
    fresh=read("fresh.json")
    p,secondary=fresh["primary"],fresh["descriptive_only"]
    need(p["restart_test"]=="INCONCLUSIVE" and p["restart_reason"]=="scope-changed" and
         not p["counts_towards_p14"] and p["commits_verified"]==p["generation"],"preserve outcome")
    need(secondary["generation_before"]<secondary["withdrawal_generation"]==p["generation"]
         and secondary["remaining_lower_ns"]>0 and
         secondary["signed_ttl_ns"]==secondary["remaining_lower_ns"]+secondary["first_cycle_upper_age_ns"]==3000000000,
         "previous authorization")
    prev=-1
    for i,rec in enumerate(secondary["stages"]):
        need(rec["i"]==i and prev<rec["read_start_ns"]<=rec["read_end_ns"] and
             rec["operational"]==("failed" if i<9 else "applied"),"observations")
        prev=rec["read_end_ns"]
    need(len(secondary["stages"])==16,"observation count")
    print(json.dumps(dict(waves_meeting_joint_deadline=total,waves=2,delayed=delayed,controls=controls,
                          stale_challenges=tests,stale_executed=executed,files=len(hashes))))
if __name__=="__main__":
    verify()
