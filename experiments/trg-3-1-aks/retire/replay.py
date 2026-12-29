"""Public ACI receipt replay. No rights or credentials required."""
import hashlib,json,subprocess,sys
from pathlib import Path
def pin(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def need(x):
    if not x: raise ValueError("archive")
def canon(x):return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()
before="evidence/power.json"
after="evidence/after-retirement.json"
retired="evidence/retired.json"
stop="evidence/stop-test.json"
quota="evidence/not-started.json"
archive=json.loads(Path("evidence/archive-summary.json").read_bytes())
receipt=json.loads(Path(retired).read_bytes())
source=json.loads(Path(before).read_bytes())
target=json.loads(Path(after).read_bytes())
by={x["name"]:x for x in archive["records"]}
need(len(by)==len(source["aci"])==len(receipt["entries"])==len(archive["records"])==10)
need(not target["aci"] and not target["target"] and all(w["state"]=="Disabled" for w in target["workflows"]))
for x in receipt["entries"]:
    row=by[x["name"]].copy()
    h=row.pop("archive_sha256")
    need(row.pop("copies_verified")==2 and x["archive_sha256"]==h==hashlib.sha256(canon(row)).hexdigest())
    need(x["log_sha256"]==row["log_sha256"] and row["log_bytes"]==x["log_bytes"]>0)
    need(row["state_bytes"]>0 and x["state"]==row["state"] and len(row["state_sha256"])==64)
    [old]=[a for a in source["aci"] if a["name"]==x["name"]]
    need(old["source"]==row["source"] and old["exit"]==row["exit"])
cmd=[sys.executable,"-I","-B","-S","metering/reconcile.py",before,after,"--before-sha256",pin(before),
     "--after-sha256",pin(after),"--retired",retired,"--retired-sha256",pin(retired),
     "--stop-test",stop,"--stop-sha256",pin(stop),"--not-started",quota,"--not-started-sha256",pin(quota)]
q=subprocess.run(cmd,capture_output=True,timeout=40)
r=json.loads(q.stdout)
if q.returncode:print("TF_RETIRE_REFUSE",r.get("reason"))
need(q.returncode==0 and r["retained_aci_count"]==0 and not r["authorizes_aks"])
print("TF_RETIRE",json.dumps({k:r[k] for k in ("retained_aci_count","clock","usd")},sort_keys=True))
print("TF_ARCHIVED",len(by),archive["logBytes"],flush=True)
