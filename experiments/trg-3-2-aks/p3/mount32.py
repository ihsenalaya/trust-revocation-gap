"""ACR overlay on the original d88-p3fix image, for four single-wave retries of the conditions."""
from hashlib import sha256
from pathlib import Path
import importlib.util
import re

PINS={
 13:("p3-01-80-4","4a51e793dff9bde0feef958b12cb12355f005b81419b72b5cc40d582b9d8ed0c",78),
 15:("p3-01-80-1","29215d5e5c2ebfec448fd4361337d2063835ed0c18467a043aa284ffbea68953",75),
 17:("p3-02-80-1","acfcb852b83fd0a144f86cc90bd70b19ac632e632408f99c4ee3f7139dbcacaf",72),
 20:("p3-02-80-2","2f6518ac65e0ea19c63be15a412255286aa1fc8a1b9f2308f1be9a6759e0810f",72)
}
V2="d39b17dde768b9f04c116a66295c079602ded3d3f8486bd035bb39d9c5267085"
FIX="285a636c5455a1c90135ca2d9d1f21f69f811fa9194563d403f3499b80a4b960"


def before(rank,trial,pin,stores):
    if rank not in PINS or trial!=1 or pin!=PINS[rank][1]:
        raise ValueError("control_predecessor")
    root=Path("/p5/reference")
    src=root/"p3v2/audit.py"
    if sha256(src.read_bytes()).hexdigest()!=V2 or sha256((root/"p3fix/audit.py").read_bytes()).hexdigest()!=FIX:
        raise ValueError("reference_code")
    spec=importlib.util.spec_from_file_location("reference_p3",src)
    reader=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    tenant,replicas=stores._config()
    def read(which,relative):
        if which not in (0,1) or not re.fullmatch(
                rf"d88p3v2/r{rank:02d}/(?:opening\.json|plan\.json|result\.json|cleanup\.json|archive\.[0-9]{{3}}\.gz)",relative):
            raise ValueError("control_path")
        return stores._transfer(tenant,replicas[which],relative)[1]
    result=reader.audit(read,rank,1,pin)
    if not (result["scientific_replay"] and result["id"]==PINS[rank][0] and result["cleanup_reported"]
            and result["valid_at_barrier"]==80==result["size"] and result["final_channel_applied"]==PINS[rank][2]):
        raise ValueError("control_identity")


def edit(s,a,b):
    if s.count(a)!=1:raise ValueError("parent drift "+a[:55])
    return s.replace(a,b)


def wave(s):
    if s.count("d88p3fix")!=5 or s.count('f"pf-{rank:02d}"')!=2:raise ValueError("scope")
    s=s.replace("d88p3fix","d32p3").replace('f"pf-{rank:02d}"','f"pg-{rank:02d}"')
    s=edit(s,"import lease\n","import lease, mount32\n")
    s=edit(s,'"lease.py","plan.py"','"lease.py","mount32.py","reference/p3v2/audit.py","reference/p3fix/audit.py","plan.py"')
    s=edit(s,'    if rank>1:paired(rank-1,prior_attempt,prior,rows,False)\n    else:need(not prior,"unexpected_link")',
           '    mount32.before(rank,prior_attempt,prior,dual)')
    s=edit(s,'need(1<=first<=last<=min(first+2,32) and (first!=1 or last==1),"range")',
           'need(first==last and first in mount32.PINS and rows[first-1]["id"]==mount32.PINS[first][0],"range")')
    s=edit(s,'print("P3_PROFILE",rows[0]["id"],len(rows),len(images),pack(pins).decode())',
         '''need(pins["modules"]["reference/p3v2/audit.py"]==mount32.V2 and
             pins["modules"]["reference/p3fix/audit.py"]==mount32.FIX,"control_pin")
        print("P3_32_PROFILE",len(mount32.PINS),len(images),pack(pins).decode())''')
    s=edit(s,'paired(rank,attempt-1,incident,rows,True)','paired(rank,attempt-1,incident,rows,True,prior)')
    s=edit(s,'def paired(rank,trial,pin,rows,retry):','def paired(rank,trial,pin,rows,retry,retry_prior):')
    s=edit(s,'    need(sha(data)==pin==clean["result_sha256"]',
           '''    need(r["schema"]=="trg.aks.d32p3.result/1" and clean["rank"]==rank and
         r["previous_sha256"]==retry_prior,"wrong_chain")
    need(sha(data)==pin==clean["result_sha256"]''')
    return s


def modules(w,e,d):
    return {"wave.py":wave(w), "evaluate.py":edit(e,'f"pf-{doc','f"pg-{doc'),
            "dual.py":edit(d,'"d88p3fix/"','"d32p3/"')}


if __name__=="__main__":
    root=Path("/p5")
    for name,value in modules(*[(root/n).read_text() for n in ("wave.py","evaluate.py","dual.py")]).items():
        compile(value,name,"exec")
        (root/name).write_text(value)

