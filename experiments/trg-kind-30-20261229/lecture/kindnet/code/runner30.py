"""Adaptateur exclusivement appelé sous garde, sans CLI d'acquisition ou configuration implicite."""
import hashlib
import json
import re
from pathlib import Path
if __package__:
    from .design30 import CAMPAIGN,CLUSTER,NODES,design
    from .replay30 import must,verify_instrument
else:
    from design30 import CAMPAIGN,CLUSTER,NODES,design
    from replay30 import must,verify_instrument

def require_entry(entry):
    must(type(entry) is dict and entry in design(),'unregistered cell')
    must(json.dumps(entry,sort_keys=True)==json.dumps(next(e for e in design() if e==entry),sort_keys=True),
         'malformed cell')
def controller_paths(root,attempt):
    must(re.fullmatch('[a-z0-9][a-z0-9_-]{1,93}',attempt),'bad attempt')
    return {'TRG_'+s.upper():str(root/'logs'/f'{attempt}-{s}.jsonl') for s in ('transport','collector','status','stages')}
def file_sha(p):
    must(p==p.resolve(strict=True),'linked input')
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(65536),b''):h.update(chunk)
    return h.hexdigest()
def collect(entry,attempt,namespace,*,guard=None,native=None):
    if not callable(getattr(guard,'admit',None)) or native is None:
        raise PermissionError('cible kindnet 3.0 absente ou non qualifiée, collecte interdite')
    require_entry(entry)
    must(re.fullmatch('trg-[a-z0-9][a-z0-9-]{0,57}',namespace),'unsafe namespace')
    must(native.CAMPAIGN==CAMPAIGN and tuple(native.NODES)==NODES,'wrong program')
    root=native.live.ROOT
    paths=controller_paths(root,attempt)
    with guard.admit(entry,attempt,namespace) as lease:
        # Ces vérifications complètent le contrôle de propriété et de version du gestionnaire.
        # La garde détient le verrou, la portée RBAC et l'identité TLS pendant la collecte.
        must(lease.cluster==CLUSTER and lease.campaign==CAMPAIGN and lease.root==root
             and root==root.resolve(strict=True) and lease.namespace==namespace and lease.namespace_uid
             and lease.controller_paths==paths and lease.proxy==native.PROXY,'lease mismatch')
        identity=json.loads(native.live.IDENTITY.read_text())
        must(lease.identity==identity and identity.get('system_uid') and
             set(identity)==set(NODES)|{CLUSTER+'-control-plane','system_uid'},'wrong node set')
        for tool in ('trg','p14-agent'):
            must(lease.binary_sha256[tool]==file_sha(root/'tools'/tool),'binary drift')
        must(lease.validate_trial(entry,namespace,attempt,CAMPAIGN,entry['profile'],
                              entry['phase']=='qualification',entry['block'],False) is None,'invalid lease result')
        return native.run(campaign=CAMPAIGN,attempt=attempt,namespace=namespace,profile=entry['profile'],
                    block=entry['block'],series=entry['serie'],long=False,pilot=entry['phase']=='qualification',
                    guard=lease,plan_entry=entry)

def replay(entry,attempt,*,native=None,audit=()):
    if native is None:raise PermissionError('rejeu natif épinglé absent')
    require_entry(entry)
    return verify_instrument(native,entry,attempt,audit=audit)
