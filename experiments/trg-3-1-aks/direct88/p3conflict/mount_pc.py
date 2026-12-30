"""ACR overlay. Only the supplementary case can be opened."""
import hashlib
from pathlib import Path
import re

PREVIOUS="a0c3960069d3d7b824d6d9388dc25d7d0b5055b21c6ab8876681b998a55151a6"
PINA="285a636c5455a1c90135ca2d9d1f21f69f811fa9194563d403f3499b80a4b960"

def before(rank,trial,pin,stores):
    if (rank,trial,pin)!=(2,1,PREVIOUS):raise ValueError("control_predecessor")
    import oldfix
    tenant,replicas=stores._config()
    def read(which,relative):
        if not re.fullmatch(r"d88p3fix/r02/(?:opening\.json|plan\.json|result\.json|cleanup\.json|archive\.[0-9]{3}\.gz)",relative):
            raise ValueError("control_path")
        return stores._transfer(tenant,replicas[which],relative)[1]
    result=oldfix.audit(read,2,1,PREVIOUS)
    if not (result["scientific_replay"] and result["id"]=="p3-01-80-2" and
            result["cleanup_reported"] and result["valid_at_barrier"]==80 and
            result["size"]==80 and result["workers"]==2):
        raise ValueError("control_identity")

def edit(s,a,b):
    if s.count(a)!=1:raise ValueError("parent drift")
    return s.replace(a,b)

def wave(s):
    if s.count("d88p3fix")!=5 or s.count('f"pf-{rank:02d}"')!=2:raise ValueError("scope")
    s=s.replace("d88p3fix","d88p3conflict").replace('f"pf-{rank:02d}"','f"pc-{rank:02d}"')
    s=edit(s,"import lease\n","import lease, mount_pc\n")
    s=edit(s,'"lease.py","plan.py"','"lease.py","oldfix.py","mount_pc.py","plan.py"')
    s=edit(s,'    if rank>1:paired(rank-1,prior_attempt,prior,rows,False)\n    else:need(not prior,"unexpected_link")',
           '    mount_pc.before(rank,prior_attempt,prior,dual)')
    s=edit(s,'need(1<=first<=last<=min(first+2,32) and (first!=1 or last==1),"range")',
           'need(first==last==2 and rows[1]["id"]=="p3-01-80-2","range")')
    s=edit(s,'print("P3_PROFILE",rows[0]["id"],len(rows),len(images),pack(pins).decode())',
           '''need(pins["modules"]["oldfix.py"]==mount_pc.PINA,"control_pin")
        print("P3CONFLICT_PROFILE",rows[1]["id"],1,len(images),pack(pins).decode())''')
    return s

def main():
    root=Path("/p5")
    if hashlib.sha256((root/"oldfix.py").read_bytes()).hexdigest()!=PINA:raise ValueError("reader_pin")
    for f,fn in [("wave.py",wave),
        ("evaluate.py",lambda s:edit(s,'f"pf-{doc','f"pc-{doc')),
        ("dual.py",lambda s:edit(s,'"d88p3fix/"','"d88p3conflict/"'))]:
        p=root/f
        text=fn(p.read_text())
        compile(text,f,"exec")
        p.write_text(text)

if __name__=="__main__":main()
