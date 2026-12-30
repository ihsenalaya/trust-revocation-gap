"""P3v2 only. The complete P3Fix replay is hash-pinned; original bytes remain inputs."""
from pathlib import Path
import hashlib

FIX_PIN="285a636c5455a1c90135ca2d9d1f21f69f811fa9194563d403f3499b80a4b960"
PRIOR="87f432fcc2aac68c371a5b3de32ebe37dd6f731978cb033c85eebab61b0cbc7b"
INCIDENT="bfbae5193ac1c0ba9aba510bebee6c931ef8de506b89171bc62cbb8fff748683"

def check_transition(receipt,opening,plan,result):
    rank=receipt["rank"]
    trial=opening["prior_attempt"]
    bridge=opening["transition"]
    check(plan["transition"]==result["transition"]==bridge and type(trial)==int and
          plan["prior_attempt"]==result["prior_attempt"]==trial and 1<=trial<=3,"transition")
    if rank==3:
        check(trial==2 and opening["previous_sha256"] not in (INCIDENT,PRIOR,"0"*64) and
              bridge["schema"]=="trg.aks.p3.transition/1" and bridge["previous"]=="d88p3/r02/a02" and
              bridge["previous_sha256"]==opening["previous_sha256"] and bridge["incident_sha256"]==INCIDENT and
              bridge["predecessor_sha256"]==PRIOR and bridge["attempt"]==2 and
              HEX.fullmatch(bridge["archive_sha256"]) and HEX.fullmatch(bridge["cleanup_sha256"]),"r02_link")
    else:
        check(bridge is None and opening["previous_sha256"] not in (PRIOR,INCIDENT,"0"*64),"v2_predecessor")
    receipt.update(transition=bridge,prior_attempt=trial)

def _reader():
    raw=(Path(__file__).resolve().parents[1]/"p3fix"/"audit.py").read_bytes()
    if hashlib.sha256(raw).hexdigest()!=FIX_PIN:raise ValueError("unapproved_reader")
    s=raw.decode()
    s=s.replace("d88p3fix","d88p3v2")
    for before,after in [
            ("1<=rank<=32","3<=rank<=32"),
            ('profile="AKS-3.1-multi-B-P3fix-v1"','profile="AKS-3.1-multi-B-P3v2"'),
            ("    return receipt,op,plan,result,cleanup,files,clock",
             "    check_transition(receipt,op,plan,result)\n    return receipt,op,plan,result,cleanup,files,clock")]:
        if s.count(before)!=1:raise ValueError("reader_drift")
        s=s.replace(before,after)
    # No trace rewriting or replacement of the physical pf-RR-II names.
    return compile(s,"p3v2-audit","exec")

exec(_reader())
