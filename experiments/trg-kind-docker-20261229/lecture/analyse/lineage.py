"""Vérification locale du gel sans dépendre des exécutables privés."""
import hashlib,json
from pathlib import Path
C='trg-kind-20261228t1329z-3b4e2d1'
PREVIOUS='dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b'
J='f754198b9050a893e38096d2d3a8cbddf5aa28c00997b35c4419a1a1ce8ffd82'
PIN='4dd0be4577c777a4eb1dd95a743eb2d54b43efa9a6f60afd3d2dba35f72a9d69'
def require(ok,where):
    if not ok:raise ValueError(where)
def sha(f):
    require(f.resolve()==f and f.is_file(),'preuve liée ou absente')
    return hashlib.sha256(f.read_bytes()).hexdigest()
def authorized(root):
    root=Path(root).resolve()
    v=root/'v2.3'/C
    n=root/'v2.2'/C
    require(sha(n/'protocol.yaml')==sha(v/'plans/protocol-2.2.yaml')==PREVIOUS,'filiation 2.2')
    require(sha(v/'protocol.yaml')==PIN,'gel 2.3')
    for f in (root/'inventory/protocol-2.3.sha256',v/'continuation/inventory/protocol.sha256'):
        require(f.resolve()==f and f.read_text().strip()==PIN,'empreintes 2.3')
    p=json.loads((v/'protocol.yaml').read_bytes())
    prior=json.loads((n/'protocol.yaml').read_bytes())
    am=p['amendment']
    require(p['version']=='2.3-kind' and p['stage']=='frozen' and p['campaign']==C and
            p['previous_protocol_sha256']==am['previous_sha256']==PREVIOUS and
            p['parent_journal_sha256']==am['journal_sha256']==J and p['parent_journal_bytes']==892952 and
            am==json.loads((v/'plans/amendment-2.3.json').read_bytes()) and
            am['clock']==dict(period_ns=250000000,readings=481,span_max_ns=5000000) and
            sha(root/'diff/instruments-23.patch')==am['source_diff'] and
            p['conditions_22']==prior['amendment'],'avenant divergent')
    for key in set(prior)-{'amendment','version','frozen_utc','previous_protocol_sha256','inputs','support'}:
        require(p[key]==prior[key],'plan modifié '+key)
    for k,sub,allowed in [('inputs','continuation',{'src/runner.py','src/lab.py','src/p2_live.py','src/p2_replay.py','tests/test_p2_gate23.py','tools/admission23.py'}),
                          ('support','',{'tools/filter_23.py','tools/resume.sh','tools/preclose.py','plans/lineage-2.2.json','plans/protocol-2.2.yaml','plans/amendment-2.3.json'})]:
        require(set(prior[k])<=set(p[k]) and {x for x in p[k] if p[k][x]!=prior[k].get(x)}==allowed,'delta des entrées')
        for x,h in p[k].items():
            f=v/sub/x
            if x in allowed or (n/sub/x).exists() or f.exists():
                require(sha(f)==h,'entrée 2.3 modifiée '+x)
    return PIN
if __name__=='__main__':print(authorized(Path(__file__).resolve().parents[1]))
