"""ACR-only P2C01. Independent signed TCP unit with persisted assessment, external fence."""
from pathlib import Path
import ast, json, hashlib

base=Path('/release/experiments/trg-3-1-aks/p2first')
base.mkdir(parents=True)
document=Path('first/objects.yaml').read_bytes()
assert hashlib.sha256(document).hexdigest()=='e5333086be9cd9c85f3dfdd6cd43c23b279e103ee5fdc0115d540d0ff7f48664'
original=[json.loads(d) for d in document.split(b'\n---\n')]
image='mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545'
ata_spec=dict(artifactRef=image,workload=dict(kind='StatefulSet',name='p2c-target',namespace='trg-q1'),
              sources=[dict(type='ControlledEvidence',degradedCeiling='15s',untrustedCeiling='20s')],
              stalenessBudget='4s',schedulingStrategy='PeriodicUniform',criticality='Medium',
              enforcementPolicy=dict(onRevoked='quarantine',onDegraded='quarantine',onUntrusted='quarantine'))
def rename(s):
    return s.replace('q1-','p2c-').replace('trg-role','p2c-role').replace('trustgap-controlled-evidence','p2c-controlled-evidence')
def save(p,v):
    (base/p).write_text(json.dumps(v,sort_keys=True,separators=(',',':'))+'\n')
def hashes(p):
    return hashlib.sha256((base/p).read_bytes()).hexdigest()
def edit(s,a,b,n=1):
    if s.count(a)!=n:raise RuntimeError('source_anchor:'+a[:40])
    return s.replace(a,b)

code={name+'.py':Path('p2first/'+name+'.py').read_text() for name in ('run','tcp','fence','assess')}
code['verify_subject.py']=Path('first/effect/verify_subject.py').read_text().replace('q1-target','p2c-target-0')
code['dual.py']=edit(Path('first/spool/dual.py').read_text(),'startswith("q1/")','startswith("p2c01/")')
for mod in ('run.py','fence.py','assess.py'):
    code[mod]=code[mod].replace('p2-','p2c-').replace('p2a01','p2c01')
code['assess.py']=edit(code['assess.py'],'e["resource"]=="p2c-"+name',
                       'e["resource"]==("p2c-target-0" if name=="target" else "p2c-"+name)')
fence=edit(code['fence.py'],'"/api/v1/namespaces/trg-q1/pods/p2c-" + r',
           '"/api/v1/namespaces/trg-q1/pods/p2c-" + r + ("-0" if r=="target" else "")')
fence=edit(fence,'"p2c-" + role','("p2c-target-0" if role=="target" else "p2c-" + role)',2)
fence=edit(fence,'            node = spec.get("nodeName")','''            if role == "target":
                owner, = meta["ownerReferences"]
                live, = status["containerStatuses"]
                _need(owner.get("controller") is True and owner["apiVersion"] == "apps/v1"
                      and owner["kind"] == "StatefulSet" and owner["name"] == "p2c-target"
                      and _digest(owner["uid"]) == self.workload_uid_sha256
                      and live["name"] == "measure" and live["restartCount"] == 0, "target_owner")
            node = spec.get("nodeName")''')
fence+='\n_ATA_SPEC = '+repr(ata_spec)+'\n'
fence+='''
_APIS["ata"] = "/apis/trust.trustgap.io/v1alpha1/namespaces/trg-q1/artifacttrustassessments/p2c-target"
_APIS["sts"] = "/apis/apps/v1/namespaces/trg-q1/statefulsets/p2c-target"


def initial_binding(limit):
    """Wait for propagation of the scoped grants and objects. Never write here."""
    f = Fence()
    f._events = []
    while time.monotonic_ns() < limit:
        try:
            a = f._request("ata")
            w = f._request("sts")
        except _Refused as exc:
            if str(exc) not in ("http_403", "http_404"):
                raise
            time.sleep(2)
            continue
        for o, v, k in ((a, "trust.trustgap.io/v1alpha1", "ArtifactTrustAssessment"),
                        (w, "apps/v1", "StatefulSet")):
            m = o["metadata"]
            _need(o["apiVersion"] == v and o["kind"] == k and m["name"] == "p2c-target"
                  and m["namespace"] == _NS and not m.get("deletionTimestamp")
                  and m["uid"] and m["resourceVersion"] and m["generation"] > 0, "initial_identity")
        am, wm = a["metadata"], w["metadata"]
        _need(a["spec"] == _ATA_SPEC and not a.get("status") and not am.get("ownerReferences"),
              "initial_assessment")
        spec = w["spec"]
        container, = spec["template"]["spec"]["containers"]
        _need(spec["replicas"] == 1 and spec["selector"] == {"matchLabels":{"p2c-role":"target"}}
              and spec["template"]["metadata"]["labels"]["p2c-role"] == "target"
              and container["name"] == "measure" and container["image"] == _ATA_SPEC["artifactRef"],
              "initial_workload")
        return dict(uid_sha256=_digest(am["uid"]), rv_sha256=_digest(am["resourceVersion"]),
                    generation=am["generation"], workload_uid_sha256=_digest(wm["uid"]),
                    workload_rv_sha256=_digest(wm["resourceVersion"]), events=f._events)
    raise TimeoutError("initial_binding")
'''
code['fence.py']=fence

driver=code['run.py']
assert '/evidence/p2c01' in driver and 'p2c-log.trg-q1.svc' in driver
driver=edit(driver,'reply=json.loads(dec.stdout.readline(32768))',
    '''data=dec.stdout.readline(32768)
            if not data:
                record('engine_exit',dict(code=dec.wait(timeout=2)))
                raise ValueError('engine_no_output')
            reply=json.loads(data)''')
driver=edit(driver,'result=dict(scope=', "result=dict(run_id='p2c01',scope=")
driver=edit(driver,'dict(clock=stamp(),identity=identity,scope=', "dict(run_id='p2c01',clock=stamp(),identity=identity,scope=")
driver=edit(driver,"        phase='pod_binding'",'''        phase='initial_binding'
        initial=policy.initial_binding(now()+100*S)
        record('initial_binding',initial)
        phase='pod_binding' ''')
driver=edit(driver,'            f=policy.Fence()', '''            f=policy.Fence()
            f.workload_uid_sha256=initial['workload_uid_sha256']''')
driver=edit(driver,'        def subject():','''        subjects=[]
        def subject():''')
driver=edit(driver,"            need(link.get('ok') is True,'image_or_uid')",'''            need(link.get('ok') is True,'image_or_uid')
            subjects.append(link)''')
driver=edit(driver,'        history=[]','''        history=[]
        saved=[]
        revisions={initial['rv_sha256']}''')
driver=edit(driver,'            history.append(d)','''            p=reply.get('persisted')
            need(type(p)==dict and p['generation']==d['Generation'] and p['state']==d['State']
                 and p.get('action','')==d['Action'] and p['observed_generation']==initial['generation']
                 and type(p['attempts'])==int and 1<=p['attempts']<=3,'status_observation')
            need(p['uid_sha256']==initial['uid_sha256']
                 and p['workload_uid_sha256']==initial['workload_uid_sha256']
                 and p['pod_uid_sha256']==subjects[-1]['uid_sha256']
                 and p['image_id_sha256']==subjects[-1]['image_id_sha256']
                 and p['executed_digest']==subjects[-1]['executed_digest'],'status_identity')
            need(all(type(h)==str and len(h)==64 and all(c in '0123456789abcdef' for c in h)
                     for h in (p['rv_sha256'],p['spec_sha256']))
                 and p['rv_sha256'] not in revisions
                 and (not saved or saved[0]['spec_sha256']==p['spec_sha256']),'status_revision')
            need(before[1]<=p['before_utc_ns']<=p['after_utc_ns']<=after[1],'status_time')
            saved.append(p)
            revisions.add(p['rv_sha256'])
            result['persisted_count']=len(saved)
            history.append(d)''')
assert "record('appraisal',dict(before=before,after=after,command=cmd,**reply))" in driver

# A StatefulSet must use Always. Never reopen the TCP workload on completion or reattach
# a restarted process to a live collector. No probe listeners before the launch grant.
driver=edit(driver,"UID=os.environ['POD_UID']",'''UID=os.environ['POD_UID']
SESSION=secrets.token_hex(32)''')
driver=edit(driver,"'X-UID':UID,", "'X-UID':UID,'X-P2C-Session':SESSION,")
driver=edit(driver,'    control={}', '''    control={"run_id":"p2c01"}
    sessions={}''')
driver=edit(driver,'                if post:', '''                session=self.headers.get("X-P2C-Session","")
                need(len(session)==64 and all(c in "0123456789abcdef" for c in session),"producer_session")
                with lock:
                    if r not in sessions:
                        need(not post and self.path=="/control" and control.get("ready") is True
                             and not control.get("end") and "start" not in control,"session_closed")
                        sessions[r]=digest(session.encode())
                    need(sessions[r]==digest(session.encode()),"session_changed")
                if post:''')
driver=edit(driver,'                if reply.get("end"):', '''                need(reply.get("run_id")=="p2c01","run_identity")
                if reply.get("end"):''')
driver=edit(driver,'        tcp.exercise(ROLE,UID,b["peers"],emit,b["origin"])','''        need(b["peers"][ROLE]["uid"]==UID and b["origin"]>time.time_ns(),"launch_grant")
        tcp.exercise(ROLE,UID,b["peers"],emit,b["origin"])''')
driver=edit(driver,'        sys.exit(3)','''        sys.exit(3)
    finally:
        if ROLE=="target":
            # Stay dormant until external shutdown, including on an aborted run.
            threading.Event().wait()''')
code['run.py']=driver
for name,source in code.items():
    ast.parse(source)
    assert '$'+'{' not in source
    (base/name).write_text(source)
pins={name:hashes(name) for name in code}
def sel(role):
    return {'matchLabels':{'p2c-role':role}}
def both(role):
    return {d:[{k:[{'podSelector':sel(role)}],'ports':[{'port':8080,'protocol':'TCP'}]}] for d,k in [('ingress','from'),('egress','to')]}
def target_rule(group,resource,*verbs):
    return dict(apiGroups=[group],resources=[resource],resourceNames=['p2c-target'],verbs=list(verbs))
def target_meta():
    return dict(name='p2c-target',namespace='trg-q1')
# The ATA is instantiated once. The collector cannot create it or edit its spec.
objects=[dict(apiVersion='trust.trustgap.io/v1alpha1',kind='ArtifactTrustAssessment',
              metadata=dict(**target_meta(),annotations={'kustomize.toolkit.fluxcd.io/ssa':'IfNotPresent'}),
              spec=ata_spec),
         dict(apiVersion='v1',kind='Service',metadata=target_meta(),
              spec=dict(clusterIP='None',selector=sel('target')['matchLabels'],
                        ports=[dict(port=8080,protocol='TCP',targetPort=8080)]))]
for prev in original:
    if prev['kind'] in ('ServiceAccount','PersistentVolumeClaim'):continue
    data=json.loads(rename(json.dumps(prev)))
    kind=data['kind']
    name=data['metadata']['name']
    assert name.startswith('p2c-') and data['metadata']['namespace']=='trg-q1'
    if kind=='ConfigMap':data['data']={'phase':'p2c01'}
    if kind=='RoleBinding':data['subjects']=prev['subjects']
    if kind=='Role':
        cm,pods,net=data['rules']
        assert cm['resourceNames']==['p2c-controlled-evidence'] and cm['verbs']==['get','update']
        assert net['resourceNames']==['p2c-fence'] and net['verbs']==['get','patch']
        assert pods['resourceNames']==['p2c-target','p2c-witness','p2c-client'] and pods['verbs']==['get']
        pods['resourceNames'][0]='p2c-target-0'
        data['rules'].extend([target_rule('apps','statefulsets','get'),
                              target_rule('trust.trustgap.io','artifacttrustassessments','get'),
                              target_rule('trust.trustgap.io','artifacttrustassessments/status','get','update')])
    if kind=='NetworkPolicy':
        s=data['spec']
        if name=='p2c-fence':
            s.update(podSelector=sel('target'),policyTypes=['Ingress','Egress'],**both('client'))
        elif name=='p2c-client':
            s['ingress']=[{'from':s['egress'][2]['to'],'ports':[{'port':8080,'protocol':'TCP'}]}]
        elif name=='p2c-out':
            # Client:8080 is NEVER allowed here. Only the fence can grant it for the target.
            assert len(s['egress'])==2 and all(port['port'] in (53,8079) for x in s['egress'] for port in x['ports'])
            objects.append(dict(apiVersion=data['apiVersion'],kind=kind,metadata=dict(name='p2c-witness-link',namespace='trg-q1'),
                                spec=dict(podSelector=sel('witness'),policyTypes=['Ingress','Egress'],**both('client'))))
    if kind=='Pod':
        s=data['spec']
        s['serviceAccountName']=prev['spec']['serviceAccountName']
        c=s['containers'][0]
        if name=='p2c-collector':
            s['volumes'][-1]=prev['spec']['volumes'][-1]
            assert s['volumes'][-1]['persistentVolumeClaim']['claimName']=='q1-evidence'
            c['volumeMounts'][-1]['subPath']='p2c-only'
            s['securityContext']['fsGroupChangePolicy']='OnRootMismatch'
        c['command'][-1]="import hashlib,pathlib,runpy; h="+repr(pins)+"; all(hashlib.sha256(pathlib.Path('/code',p).read_bytes()).hexdigest()==v for p,v in h.items()) or __import__('sys').exit(71); runpy.run_path('/code/run.py',run_name='__main__')"
        ast.parse(c['command'][-1])
        if name=='p2c-target':
            assert c['name']=='measure' and c['image']==image and s['serviceAccountName']=='q1-producer'
            assert s['automountServiceAccountToken'] is False
            labels=data['metadata']['labels']
            assert labels==sel('target')['matchLabels']
            # StatefulSet templates require Always and reject activeDeadlineSeconds.
            s['restartPolicy']='Always'
            del s['activeDeadlineSeconds']
            data=dict(apiVersion='apps/v1',kind='StatefulSet',metadata=target_meta(),
                      spec=dict(serviceName='p2c-target',replicas=1,selector=sel('target'),
                                updateStrategy=dict(type='OnDelete'),
                                template=dict(metadata=dict(labels=labels),spec=s)))
    objects.append(data)
assert len(objects)==15 and len({(d['kind'],d['metadata']['name']) for d in objects})==len(objects)
assert {d['metadata']['name'] for d in objects if d['kind']=='Pod'}=={'p2c-client','p2c-witness','p2c-collector'}
assert {d['metadata']['name'] for d in objects if d['kind']=='StatefulSet'}=={'p2c-target'}
assert {x['metadata']['name'] for x in objects if x['kind']=='NetworkPolicy'}=={'p2c-witness-link','p2c-client','p2c-fence','p2c-sink','p2c-out'}
resources=[]
for i,obj in enumerate(objects):
    p='object-%02d.yaml'%i
    save(p,obj)
    resources.append(p)
k=json.loads(Path('first/kustomization.yaml').read_text())
k.update(resources=resources,configMapGenerator=[{'name':'p2c-code','files':list(code)}])
save('kustomization.yaml',k)
print('Q1_BUNDLE',json.dumps({'scope':'p2c01','objects':len(objects),'sha':pins,'spec':hashlib.sha256(json.dumps(objects,sort_keys=True).encode()).hexdigest()},sort_keys=True))
