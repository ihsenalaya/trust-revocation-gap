"""Offline independent review of the public, incomplete Azure evidence."""
from pathlib import Path
import hashlib, json, subprocess, sys
def sha(f):
    return hashlib.sha256(Path(f).read_bytes()).hexdigest()
def run(args,code=0):
    p=subprocess.run([sys.executable,"-I","-B","-S",*args],capture_output=True,timeout=35)
    if p.returncode!=code:
        print("TF_EVIDENCE_FAILURE",args[0],p.returncode,flush=True)
        if args[0].startswith("metering") and p.stdout:
            print("TF_METER_ERROR",json.loads(p.stdout).get("reason","unknown"))
        raise SystemExit(4)
    return p.stdout
stop="evidence/stop-test.json"
unstarted="evidence/not-started.json"
charges=json.loads(run(["metering/estimate.py","evidence/survey.json","--stop-test",stop,
                        "--stop-sha256",sha(stop),"--not-started",unstarted,"--not-started-sha256",sha(unstarted)]))
if charges["authorizes_aks"] is not False:
    raise SystemExit(4)
print("TF_METER",json.dumps(charges["usd"],sort_keys=True),flush=True)
print("TF_ACTIVITIES",json.dumps(charges["clock"],sort_keys=True),flush=True)
run(["control/admit.py","--diagnostic","evidence","/tmp/decision","--phase","initial"],3)
r=json.loads(Path("/tmp/decision/decision.json").read_bytes())
if r["outcome"]!="REFUSE" or r["scientific_allowed"] or r["compute_allowed"]:
    raise SystemExit(5)
print("TF_MISSING",",".join(c["control"] for c in r["controls"] if c["status"]!="VERIFIED"))
print("TF_PARTIAL",json.dumps(r["partial_checks"],sort_keys=True))
