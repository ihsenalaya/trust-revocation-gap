"""Verify the sole dependent of a stopped, temporary combined arm before owner retirement."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import review_combined as review
from review_combined import check,decode,sha,C
import retirement

def verify(folder):
    archive=folder/"dual.json"
    files,digest=review.load(archive)
    doc=decode(files["render.json"])
    actual=retirement.prepare(decode(archive.read_bytes()))
    ticket,=folder.glob("private-preserve-*/ticket.json")
    check(decode(ticket.read_bytes())==actual,"ticket")
    check(doc["contrast"]["treatment"]==C.TREATMENT and doc["phase"]=="qualification" and
          doc["controlImage"].endswith("@"+C.IMAGE) and actual["raw_sha256"]==digest,"scope")
    end=folder/"expired.private"
    data=decode(end.read_bytes())
    retirement.verify_decision(data["decision"],actual["scope"],actual["created"])
    rec=decode(data["decision"]["record"])
    b=rec["Binding"]
    d=data["channel"]
    check(b["AssessmentUID"]==d["assessmentUID"]==data["assessment"]["uid"] and
          b["WorkloadUID"]==d["workloadUID"] and d["state"]==data["state"]==rec["State"] and
          d["state"] in ("Unknown","REVOKED") and d["operational"]=="applied" and
          d["image"]==b["Image"] and d["generation"]==str(rec["Generation"]),"decision")
    policy=data["policy"]
    uid,rv=review.check_policy(policy,doc["ns"],b["AssessmentUID"],b["WorkloadUID"])
    check(not policy["metadata"].get("finalizers") and policy["metadata"].get("deletionTimestamp") is None,
          "pending_deletion")
    active=decode(files["active.np.json"])
    check(active["metadata"]["uid"]!=uid and decode(files["released.window.json"])["absent"] is True,
          "prior_rule_not_removed")
    print(sha(ticket.read_bytes()),sha(end.read_bytes()),"verified distinct terminal policy")

if __name__=="__main__":
    verify(Path(sys.argv[1]))
