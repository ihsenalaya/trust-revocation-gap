"""ACR build only. Derive a separate namespace-scoped, eight-flow acquisition from Q1."""
from pathlib import Path
import ast, json, hashlib
base=Path('/release/experiments/trg-3-1-aks/p2first')
base.mkdir(parents=True)
document=Path('first/objects.yaml').read_bytes()
assert hashlib.sha256(document).hexdigest()=='e5333086be9cd9c85f3dfdd6cd43c23b279e103ee5fdc0115d540d0ff7f48664'
original=[json.loads(d) for d in document.split(b'\n---\n')]
def rename(s):
    return s.replace('q1-','p2b-').replace('trg-role','p2b-role').replace('trustgap-controlled-evidence','p2b-controlled-evidence')
def save(p,v):
    (base/p).write_text(json.dumps(v,sort_keys=True,separators=(',',':'))+'\n')
def hashes(p):
    return hashlib.sha256((base/p).read_bytes()).hexdigest()
code={name+'.py':Path('p2first/'+name+'.py').read_text() for name in ('run','tcp','fence','assess')}
code['verify_subject.py']=Path('first/effect/verify_subject.py').read_text().replace('q1-target','p2b-target')
code['dual.py']=Path('first/spool/dual.py').read_text().replace('startswith("q1/")','startswith("p2a02/")')
for mod in ('run.py','fence.py','assess.py'):
    code[mod]=code[mod].replace('p2-','p2b-').replace('p2a01','p2a02')
driver=code['run.py']
assert '/evidence/p2a02' in driver and 'p2b-log.trg-q1.svc' in driver
assert driver.count('reply=json.loads(dec.stdout.readline(32768))')==1
driver=driver.replace('reply=json.loads(dec.stdout.readline(32768))',
    '''data=dec.stdout.readline(32768)
            if not data:
                record('engine_exit',dict(code=dec.wait(timeout=2)))
                raise ValueError('engine_no_output')
            reply=json.loads(data)''')
driver=driver.replace('result=dict(scope=', "result=dict(run_id='p2a02',retry_of='p2a01',scope=")
driver=driver.replace('dict(clock=stamp(),identity=identity,scope=', "dict(run_id='p2a02',retry_of='p2a01',clock=stamp(),identity=identity,scope=")
code['run.py']=driver
for name,source in code.items():
    ast.parse(source)
    assert '$'+'{' not in source
    (base/name).write_text(source)
pins={name:hashes(name) for name in code}
def sel(role):
    return {'matchLabels':{'p2b-role':role}}
def both(role):
    return {d:[{k:[{'podSelector':sel(role)}],'ports':[{'port':8080,'protocol':'TCP'}]}] for d,k in [('ingress','from'),('egress','to')]}
objects=[]
for prev in original:
    if prev['kind'] in ('ServiceAccount','PersistentVolumeClaim'):continue
    data=json.loads(rename(json.dumps(prev)))
    kind=data['kind']
    name=data['metadata']['name']
    assert name.startswith('p2b-') and data['metadata']['namespace']=='trg-q1'
    if kind=='ConfigMap':data['data']={'phase':'p2a02'}
    if kind=='RoleBinding':data['subjects']=prev['subjects']
    if kind=='NetworkPolicy':
        s=data['spec']
        if name=='p2b-fence':
            s.update(podSelector=sel('target'),policyTypes=['Ingress','Egress'],**both('client'))
        elif name=='p2b-client':
            s['ingress']=[{'from':s['egress'][2]['to'],'ports':[{'port':8080,'protocol':'TCP'}]}]
        elif name=='p2b-out':
            # Client:8080 is NEVER allowed here. Only the fence can grant it for the target.
            assert len(s['egress'])==2 and all(port['port'] in (53,8079) for x in s['egress'] for port in x['ports'])
            objects.append(dict(apiVersion=data['apiVersion'],kind=kind,metadata=dict(name='p2b-witness-link',namespace='trg-q1'),
                                spec=dict(podSelector=sel('witness'),policyTypes=['Ingress','Egress'],**both('client'))))
    if kind=='Pod':
        s=data['spec']
        s['serviceAccountName']=prev['spec']['serviceAccountName']
        c=s['containers'][0]
        if name=='p2b-collector':
            s['volumes'][-1]=prev['spec']['volumes'][-1]
            assert s['volumes'][-1]['persistentVolumeClaim']['claimName']=='q1-evidence'
            # RWO after Q1 completed. This container cannot navigate into the Q1 directory.
            c['volumeMounts'][-1]['subPath']='p2b-only'
            s['securityContext']['fsGroupChangePolicy']='OnRootMismatch'
        c['command'][-1]="import hashlib,pathlib,runpy; h="+repr(pins)+"; all(hashlib.sha256(pathlib.Path('/code',p).read_bytes()).hexdigest()==v for p,v in h.items()) or __import__('sys').exit(71); runpy.run_path('/code/run.py',run_name='__main__')"
        ast.parse(c['command'][-1])
    objects.append(data)
assert len(objects)==13 and len({d['metadata']['name'] for d in objects if d['kind']=='Pod'})==4
assert not any(x['kind']=='NetworkPolicy' and x['metadata']['name'] not in {'p2b-witness-link','p2b-client','p2b-fence','p2b-sink','p2b-out'} for x in objects)
resources=[]
for i,obj in enumerate(objects):
    p='object-%02d.yaml'%i
    save(p,obj)
    resources.append(p)
k=json.loads(Path('first/kustomization.yaml').read_text())
k.update(resources=resources,configMapGenerator=[{'name':'p2b-code','files':list(code)}])
save('kustomization.yaml',k)
print('Q1_BUNDLE',json.dumps({'scope':'p2a02','objects':len(objects),'sha':pins,'spec':hashlib.sha256(json.dumps(objects,sort_keys=True).encode()).hexdigest()},sort_keys=True))
