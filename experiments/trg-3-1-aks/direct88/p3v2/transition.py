"""P3v2 starts at rank 3. Only orchestration and storage names differ from dd2f."""
import hashlib
from pathlib import Path
import re

ROOT=Path("/p5")
BIN="8bf47753d8767cf04668e5db51185c50b91c35493a2704e80536d8bbc9314735"
PREAUDIT="6b941c18d4ab69b8946ed84375b43e5ea400b59913bc391bccc395593fa395af"
R01="87f432fcc2aac68c371a5b3de32ebe37dd6f731978cb033c85eebab61b0cbc7b"
INCIDENT="bfbae5193ac1c0ba9aba510bebee6c931ef8de506b89171bc62cbb8fff748683"
SCOPE="d88p3v2"

def need(ok):
    if not ok:raise ValueError("p3v2_transition")

def entrance(rank,trial,pin):
    need(type(rank)==type(trial)==int and 3<=rank<=32 and 1<=trial<=3 and
         re.fullmatch("[a-f0-9]{64}",pin) and pin!="0"*64)
    need(pin not in (INCIDENT,R01))
    if rank==3:need(trial==2)

def evidence(read,audit,pin):
    """Verify the two pre-existing receipts and both archives on the isolated handoff."""
    bad=audit.validate_backup(read,2,1,INCIDENT)
    need(bad["producer_outcome"]=="invalid" and not bad["measurement_started"] and
         bad["cleanup_reported"] and bad["previous_sha256"]==R01)
    prior=audit.audit(read,2,2,pin)
    need(prior["scientific_replay"] and prior["cleanup_reported"] and
         prior["incident_sha256"]==INCIDENT and prior["previous_sha256"]==R01 and
         prior["id"]=="p3-01-80-2" and prior["attempt"]==2 and prior["status"] in ("ok","censored"))
    return dict(schema="trg.aks.p3.transition/1",previous="d88p3/r02/a02",attempt=2,
                previous_sha256=pin,incident_sha256=INCIDENT,predecessor_sha256=R01,
                archive_sha256=prior["archive_sha256"],cleanup_sha256=prior["cleanup_sha256"])

def link(rank,trial,pin,stores):
    entrance(rank,trial,pin)
    if rank!=3:return None
    import preaudit
    tenant,replicas=stores._config()
    def read(which,relative):
        need(which in (0,1) and re.fullmatch(
            r"d88p3/r02/(?:a02/)?(?:opening\.json|plan\.json|result\.json|cleanup\.json|archive\.[0-9]{3}\.gz)",relative))
        return stores._transfer(tenant,replicas[which],relative)[1]
    return evidence(read,preaudit,pin)

def edit(s,a,b):
    if s.count(a)!=1:raise ValueError("unexpected dd2f template")
    return s.replace(a,b)

def adapt(s):
    if s.count("d88p3fix")!=5:raise ValueError("prefix")
    s=s.replace("d88p3fix",SCOPE)
    s=edit(s,"import lease\n","import lease, transition\n")
    s=edit(s,'"lease.py","plan.py"','"lease.py","transition.py","preaudit.py","plan.py"')
    s=edit(s,'    if rank>1:paired(rank-1,prior_attempt,prior,rows,False)\n    else:need(not prior,"unexpected_link")',
           '''    bridge=transition.link(rank,prior_attempt,prior,dual)
    if rank>3:paired(rank-1,prior_attempt,prior,rows,False)''')
    s=edit(s,'    need(sha(data)==pin==clean["result_sha256"]',
           '''    need(r["schema"]=="trg.aks.d88p3v2.result/1" and clean["rank"]==rank and
         r["rank"]>=3 and (not retry or r["previous_sha256"]==retry_prior),"wrong_chain")
    need(sha(data)==pin==clean["result_sha256"]''')
    s=edit(s,'def paired(rank,trial,pin,rows,retry):','def paired(rank,trial,pin,rows,retry,retry_prior=None):')
    s=edit(s,'paired(rank,attempt-1,incident,rows,True)','paired(rank,attempt-1,incident,rows,True,prior)')
    s=edit(s,'    op=dict(schema=','    op=dict(transition=bridge,prior_attempt=prior_attempt,schema=')
    s=edit(s,'    doc=dict(rank=','    doc=dict(transition=bridge,prior_attempt=prior_attempt,rank=')
    s=edit(s,'    out=dict(schema=','    out=dict(transition=bridge,prior_attempt=prior_attempt,schema=')
    s=edit(s,'need(1<=first<=last<=min(first+2,32) and (first!=1 or last==1),"range")',
           'need(3<=first<=last<=min(first+2,32),"range")')
    s=edit(s,'print("P3_PROFILE",rows[0]["id"],len(rows),len(images),pack(pins).decode())',
           '''need(pins["operator"]==transition.BIN and pins["modules"]["preaudit.py"]==transition.PREAUDIT,"dd2f_pin")
        print("P3V2_PROFILE",rows[2]["id"],len(rows)-2,len(images),pack(pins).decode())''')
    return s

def mount():
    for path,pin in ((Path("/trg-p3"),BIN),(ROOT/"preaudit.py",PREAUDIT)):
        need(hashlib.sha256(path.read_bytes()).hexdigest()==pin)
    for name,patch in (("wave.py",adapt),("dual.py",lambda x:edit(x,'"d88p3fix/"','"d88p3v2/"'))):
        path=ROOT/name
        dst=patch(path.read_text())
        compile(dst,name,"exec")
        path.write_text(dst)

if __name__=="__main__":mount()
