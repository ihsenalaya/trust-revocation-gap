"""Adapt the frozen P2 HTTP scripts for the two existing lab namespaces."""
import json,sys,subprocess,re,hashlib,argparse
from pathlib import Path
H=Path(__file__).parent
A=H.parents[1]
NS='trg31-hc-a'
Q='trg-q1'
APP='p2d-target'
LABEL='trg31.io/target'
G='trust.trustgap.io'
N='networking.k8s.io'
R='rbac.authorization.k8s.io'
IMG='mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545'
PILOT='/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824'
def item(v,k,n,name,**kw):
    return dict(apiVersion=v,kind=k,metadata=dict(name=name,namespace=n),**kw)
def rule(g,r,v,*names):
    return dict(apiGroups=[g],resources=[r],verbs=v.split(),**(dict(resourceNames=list(names)) if names else {}))
def field(k,f):
    return dict(name=k,valueFrom=dict(fieldRef=dict(fieldPath=f)))
def render(opt):
    rank=opt.rank
    assert re.fullmatch(r'[a-z0-9]{5,50}\.azurecr\.io',opt.registry) and int(opt.id[3:5])==rank
    assert 1<=rank<=8 and len(set(opt.nodes))==2 and re.fullmatch('p2r[0-9]{2}a[0-9]{2}',opt.id)
    import csv
    trial=[r for r in csv.DictReader((H.parent/'couverture.csv').open()) if r['serie']=='p2'][rank-1]
    assert trial['id_source']==f'p2-plan-{rank:02d}'
    node=opt.nodes[(rank-1)//4]
    client=opt.nodes[1-(rank-1)//4] if trial['placement']=='inter' else node
    name=opt.id
    pilot=opt.registry+PILOT
    # Reuse the exact protocol module rather than regenerating its probes.
    raw=subprocess.check_output(['git','cat-file','blob','5809a1b0c33a15226e639f8589d8185dad9158de'])
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='5809a1b0c33a15226e639f8589d8185dad9158de'
    data={'p2.py':raw.decode(),'probe88.py':(H/'probe88.py').read_text(encoding='utf-8')}
    yield item('v1','ConfigMap',NS,name,immutable=True,data=data)
    ccode={k:(H/k).read_text(encoding='utf-8') for k in ('read88.py','p2analyze.py')}
    ccode.update({k:(H.parent/'p14'/k).read_text(encoding='utf-8') for k in ('collect.py','observer.py','workload.py','render.py','replay.py','emit.py')})
    ccode['p2.py']=data['p2.py']
    ccode['dual.py']=(A/'first/spool/dual.py').read_text().replace('startswith("q1/")','startswith("d88p2/")')
    ccode['trial.json']=json.dumps(dict(name=name,ref=pilot,registry=opt.registry,nodes=opt.nodes,retry_of=opt.retry_of,target_node=node,client_node=client,unit=trial['id_source'],placement=trial['placement'],arm=trial['bras'],pins={k:hashlib.sha256(v.encode()).hexdigest() for k,v in ccode.items()}))
    yield item('v1','ConfigMap',Q,name,immutable=True,data=ccode)
    rules=[rule('','pods','get list'),rule('','pods/log','get'),rule('','configmaps','create'),
        rule('','configmaps','get update','trg31-anchor','trg31-decision','trustgap-controlled-evidence'),
        rule('apps','replicasets','get list'),rule('apps','deployments','get patch',APP),
        rule(G,'artifacttrustassessments','get',APP),rule(G,'artifacttrustassessments/status','get update',APP),
        rule(N,'networkpolicies','create list'),rule(N,'networkpolicies','get update delete','trustgap-quarantine-'+APP)]
    yield item(R+'/v1','Role',NS,name,rules=rules)
    yield item(R+'/v1','RoleBinding',NS,name,roleRef=dict(apiGroup=R,kind='Role',name=name),
               subjects=[dict(kind='ServiceAccount',name='q1-collector',namespace=Q)])
    for role,ref in [('target',pilot),('witness',IMG)]:
        env=[field('P2_NODE','spec.nodeName'),field('P2_UID','metadata.uid'),field('P2_IP','status.podIP'),
            dict(name='P2_CAMPAIGN',value='trg31-direct88'),dict(name='P2_ATTEMPT',value=name)]
        c=dict(name='app',image=ref,command=['python3','-I','-B','-u','/code/probe88.py',role],env=env,
               resources=dict(requests={'cpu':'25m','memory':'32Mi'},limits={'cpu':'150m','memory':'96Mi'}),
               securityContext=dict(allowPrivilegeEscalation=False,readOnlyRootFilesystem=True,capabilities=dict(drop=['ALL'])),
               volumeMounts=[dict(name='code',mountPath='/code',readOnly=True)],
               readinessProbe=dict(httpGet=dict(path='/',port=8080),periodSeconds=3,timeoutSeconds=1))
        labels={'trg31.io/p2-attempt':name,'trg31.io/p2-role':role}
        if role=='target':labels[LABEL]=APP
        spec=dict(automountServiceAccountToken=False,serviceAccountName='workload',nodeSelector={'kubernetes.io/hostname':node},
           securityContext=dict(runAsNonRoot=True,runAsUser=65532,seccompProfile=dict(type='RuntimeDefault')),enableServiceLinks=False,
           volumes=[dict(name='code',configMap=dict(name=name))],containers=[c],terminationGracePeriodSeconds=2)
        yield item('apps/v1','Deployment',NS,APP if role=='target' else name+'-w',spec=dict(
           replicas=0 if role=='target' else 1,selector=dict(matchLabels=labels),template=dict(metadata=dict(labels=labels),spec=spec)))
    yield item(G+'/v1alpha1','ArtifactTrustAssessment',NS,APP,spec=dict(artifactRef=pilot,criticality='Medium',
        stalenessBudget='3s',schedulingStrategy='PeriodicUniform',
        sources=[dict(type='ControlledEvidence',degradedCeiling='15s',untrustedCeiling='1m0s')],
        enforcementPolicy=dict(onRevoked='quarantine',onDegraded='quarantine',onUntrusted='quarantine'),
        workload=dict(kind='Deployment',namespace=NS,name=APP)))

    keys={'TRG_PRIMARY','TRG_SECONDARY','TRG_PRIMARY_CLIENT_ID','TRG_SECONDARY_CLIENT_ID','AZURE_TENANT_ID'}
    previous=json.load(sys.stdin)
    assert previous['metadata']['namespace']==Q and previous['spec']['serviceAccountName']=='q1-collector'
    assert previous['status']['phase']=='Succeeded'
    storage={r['name']:r['value'] for r in previous['spec']['containers'][0]['env'] if r['name'] in keys}
    assert set(storage)==keys and storage['TRG_PRIMARY']!=storage['TRG_SECONDARY']
    templates=[json.loads(i) for i in (A/'first/objects.yaml').read_bytes().split(b"\n---\n")]
    pod,=[t for t in templates if t['kind']=='Pod' and t['metadata']['name']=='q1-collector']
    net,=[t for t in templates if t['kind']=='NetworkPolicy' and t['metadata']['name']=='q1-sink']
    select={'trg31.io/p2-sink':name}
    net['metadata']['name']=name
    net['spec'].update(podSelector=dict(matchLabels=select),ingress=[])
    net['spec']['egress'].append(dict(to=[dict(
        namespaceSelector=dict(matchLabels={'kubernetes.io/metadata.name':NS}),
        podSelector=dict(matchLabels={'trg31.io/p2-attempt':name}))],
        ports=[dict(protocol='TCP',port=8080)]))
    yield net
    pod['metadata'].update(name=name,labels=select)
    spec=pod['spec']
    spec.pop('affinity',None)
    spec.update(activeDeadlineSeconds=440,nodeSelector={'kubernetes.io/hostname':client})
    spec['volumes'][0]['configMap']['name']=name
    spec['securityContext']['fsGroupChangePolicy']='OnRootMismatch'
    c,=spec['containers']
    c.update(command=['python3','-I','-B','/code/read88.py'],image=pilot,
             env=[dict(name=k,value=v) for k,v in storage.items()]+[field('POD_UID','metadata.uid')]+env)
    c['volumeMounts'][-1]['subPath']=name+'-only'
    yield pod


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--nodes',nargs=2,required=True)
    p.add_argument('--id',required=True)
    p.add_argument('--rank',type=int,required=True)
    p.add_argument('--registry',required=True)
    p.add_argument('--retry-of')
    args=p.parse_args()
    items=list(render(args))
    for obj in items:
        obj['metadata'].setdefault('labels',{})['trg31.io/p2-run']=args.id
    print(json.dumps(dict(apiVersion='v1',kind='List',items=items),separators=(',',':')))
