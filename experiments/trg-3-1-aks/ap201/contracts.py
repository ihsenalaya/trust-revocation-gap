"""Azure build tests. These fixtures never enter the evidence prefix."""
from pathlib import Path
import sys,os,ast,json,struct
sys.path.insert(0,str(Path(__file__).parent))
os.environ['ROLE']='collector'
os.environ['POD_UID']='only-a-build-test'
import subject,tcp,run,assess
for f in Path("ap201").glob("*.py"):
    ast.parse(f.read_bytes())
def refused(fn):
    try:fn()
    except (ValueError,TypeError,AssertionError):return
    raise AssertionError('unsafe acceptance')
root=Path('/release/experiments/trg-3-1-aks/ap201')
files=[p for p in root.rglob('*.yaml') if p.name!='kustomization.yaml']
docs=[json.loads(p.read_bytes()) for p in files]
lab=[d for d in docs if d['metadata']['namespace']=='trg31-ap201']
sink=[d for d in docs if d['metadata']['namespace']=='trg-q1']
assert len(docs)==15 and len(sink)==4
assert all(d['kind'] not in ('RoleBinding','Role','Namespace') for d in sink)
assert all(d['kind'] not in ('ClusterRoleBinding','ClusterRole','Secret','Namespace') for d in docs)
role,=[d for d in lab if d['kind']=='Role']
assert not any(set(x['verbs'])&{'*','delete','deletecollection','bind','escalate'} for x in role['rules'])
ata,=[d for d in lab if d['kind']=='ArtifactTrustAssessment']
assert ata['spec']==subject._EXPECT
for role in ('client','witness'):
    np,=[d for d in lab if d['kind']=='NetworkPolicy' and d['metadata']['name']=='ap-'+role]
    assert np['spec']==subject._baseline_spec(role)
assert len([d for d in lab if d['kind']=='NetworkPolicy'])==2
assert not any(p['port']==8080 for e in subject._log_spec()['egress'] for p in e['ports'])
assert assess.assess([],[],[])['status']=='INCONCLUSIVE'
for n in (320,400):
    for i in [0,n-1]:
        for rank,flow in enumerate(assess.FLOWS,1):
            k=i*8+rank
            item=tcp.info(k,struct.pack("!I",k)+bytes(12))
            assert item['flow']==flow and item['conn']==(k if flow.endswith('_new') else (rank+(2560 if i>=320 else 0)))
assert run.check([[n*250000000,1000+n*250000000,n*250000000] for n in range(481)],481)==0
refused(lambda:run.check([[n*250000000,1000+n*250000000+int(n==15)*5000001,n*250000000] for n in range(481)],481))
refused(lambda:run.check([[n*250000000,1000+n*250000000,n*250000000] for n in range(480)],481))
assert run.ROLE=='collector'
print('AP201_INTERFACE_OK',len(docs))
