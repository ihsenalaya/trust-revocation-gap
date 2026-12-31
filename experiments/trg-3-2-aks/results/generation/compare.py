"""Paired by direction and flow type only. Nodes were replaced on AKS restart."""
import csv
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
flows = ("in_new", "in_keep", "out_new", "out_keep", "control_new", "control_keep")
w = csv.writer(sys.stdout, lineterminator="\n")
w.writerow(["node_position","version","flow","planned","observed","timely","server_received",
            "server_executed","sent_during_deny_delivered_after_restore",
            "older_generation_executed_after_restore","stale_challenge","verdict","proof"])
for i in ("01","02"):
    for version,loc in (("tcp",HERE.parent),("gen",HERE)):
        run = f"trg32-{version}-a-{i}"
        path = loc / (run+".json")
        if not path.exists() and version=="gen":
            continue
        r = json.loads(path.read_bytes())
        if not (r["run"]==run and r["copies"]==2 and r["exit"]==0 and set(r["streams"])==set(flows)):
            raise ValueError("unreconciled run")
        for f in flows:
            obs = r["streams"][f]
            late = obs.get("delayed_deliveries_after_restore")
            past = obs.get("performed_after_grant_from_older_generation")
            ch = r.get("stale_challenges",{}).get(f,{})
            def count(x):
                return len(x) if x is not None else None
            w.writerow([i,version,f,obs["planned"],obs["observed"],obs["ok"],obs["server_received"],
                        obs.get("server_executed"),count(late),count(past),ch.get("replay_reason"),
                        r["verdict"],r["backup_sha256"]])
