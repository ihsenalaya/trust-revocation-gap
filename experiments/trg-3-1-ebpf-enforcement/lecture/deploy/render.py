"""Rendu déterministe, sans accès API. Les lots sont ordonnés et jamais appliqués ici."""
import argparse, base64, json, os, re
from pathlib import Path
SYS, PRO, CTRL = ('trg31-'+n for n in ('system','protected','controls'))
GROUP = 'trust.trustgap.io'
ATA = 'artifacttrustassessments'
TAG = 'trg31.io/target'
APP = 'app.kubernetes.io/name'
ROOT = '/run/trg31-gates'
RB = 'rbac.authorization.k8s.io'
SAFE = dict(runAsUser=10001,runAsNonRoot=True,readOnlyRootFilesystem=True,
            allowPrivilegeEscalation=False,capabilities=dict(drop=['ALL']))
def require(ok, msg='incoherent'):
    if not ok: raise ValueError(msg)
def env(**values):
    return [dict(name=k,value=v) if isinstance(v,str) else
            dict(name=k,valueFrom=dict(fieldRef=dict(apiVersion='v1',fieldPath=v[0]))) for k,v in values.items()]
def mount(name,path,ro=True):return dict(name=name,mountPath=path,readOnly=ro)
def obj(api,kind,ns,name,**extra):
    md=dict(name=name)
    if ns:md['namespace']=ns
    return dict(apiVersion=api,kind=kind,metadata=md,**extra)
def container(name,image,variables=(),args=(),mounts=(),sec=SAFE):
    c=dict(name=name,image=image,imagePullPolicy='Never',securityContext=sec)
    for k,v in [('args',args),('env',variables),('volumeMounts',mounts)]:
        if v:c[k]=list(v)
    return c
def render(config,backend,action,target_node,client_node):
    require(backend in ('A','B','C') and action in ('evict','quarantine'))
    require(all(re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,62}',n) for n in (target_node,client_node)))
    img=config['images']
    for k in ['probe','observer','source']+(['native'] if backend=='A' else ['controller','webhook'])+(['agent','gate'] if backend=='C' else []):
        require(bool(re.fullmatch(r'[a-z0-9./:_-]+@sha256:[0-9a-f]{64}',img[k])),k)
    key,ca=config['signer_public'],config['webhook_ca']
    require(len(base64.b64decode(key,validate=True))==32)
    require(base64.b64decode(ca,validate=True).startswith(b'-----BEGIN CERTIFICATE-----'))
    batches={k:[] for k in ('00-scope','10-access','20-services','30-guard','40-challenge','50-control','60-witness')}
    scope,roles,services,guard,subjects,run,peers=batches.values()
    for ns in (SYS,PRO,CTRL):
        n=obj('v1','Namespace',None,ns)
        n['metadata']['labels']={'trg31.io/experiment':'dedicated'}
        scope.append(n)
        roles.append(obj('v1','ConfigMap',ns,'trg31-probes',data={'plan.json':'{}'}))
        if ns!=SYS:roles.append(obj('v1','ServiceAccount',ns,'trg31-app',automountServiceAccountToken=False))
    def rights(user,ns,*lines):
        if ns==PRO:roles.append(obj('v1','ServiceAccount',SYS,user))
        rules=[]
        for group,resources,verbs,*names in lines:
            rule=dict(apiGroups=[group],resources=resources.split(),verbs=verbs.split())
            if names:rule['resourceNames']=names
            rules.append(rule)
        roles.extend([obj(RB+'/v1','Role',ns,user,rules=rules),obj(RB+'/v1','RoleBinding',ns,user,
                      subjects=[dict(kind='ServiceAccount',namespace=SYS,name=user)],
                      roleRef=dict(apiGroup=RB,kind='Role',name=user))])
    reads='get list watch' if backend=='A' else 'get'
    ops='create' if backend=='A' else 'get create update delete'
    rights('controller',PRO,(GROUP,ATA,reads),(GROUP,ATA+'/status','update','assessment'),
           ('','configmaps',reads if backend=='A' else 'get create update'),
           ('apps','deployments',reads+' patch'),('','pods','list' if backend!='A' else reads+' patch'),
           ('','pods/eviction','create'),('networking.k8s.io','networkpolicies',ops),
           *([('','events','create patch')] if backend=='A' else [('apps','replicasets','list'),('cilium.io','ciliumnetworkpolicies',ops)]))
    lookup=[(GROUP,ATA,'get','assessment'),('apps','replicasets','get'),('apps','deployments','get','target'),
            ('','configmaps','get','trg31-anchor','trg31-decision')]
    if backend!='A':rights('webhook',PRO,*lookup)
    if backend=='C':rights('agent',PRO,*lookup,('','pods','get list'))
    rights('observer',PRO,('','configmaps','get','trg31-decision'),('','pods','get'))
    rights('observer',CTRL,('','pods','get'))
    def dep(batch,name,ns,sa,c,vol=(),nodes=None,init=None,daemon=False):
        lbl={APP:name}
        if name=='target':lbl[TAG]=name
        security=dict(seccompProfile=dict(type='RuntimeDefault'))
        spec=dict(containers=[c],automountServiceAccountToken=(ns==SYS and name!='source'),
                  securityContext=security,enableServiceLinks=False,nodeSelector={'kubernetes.io/os':'linux','kubernetes.io/arch':'amd64'})
        if sa:spec['serviceAccountName']=sa
        if name in ('source','webhook'):security['fsGroup']=10001
        if vol:spec['volumes']=list(vol)
        if nodes:spec['nodeSelector'].update(nodes)
        if init:
            spec['initContainers']=[init]
            spec['nodeSelector']['trg31.io/eligible']='true'
        workload=dict(selector=dict(matchLabels=lbl),template=dict(metadata=dict(labels=lbl),spec=spec))
        if not daemon:workload.update(replicas=int(name!='target'),strategy=dict(type='Recreate'))
        else:workload['updateStrategy']={'type':'OnDelete'}
        batch.append(obj('apps/v1','DaemonSet' if daemon else 'Deployment',ns,name,spec=workload))
    def service(name,port,to):
        services.append(obj('v1','Service',SYS,name,spec=dict(selector={APP:name},ports=[dict(port=port,targetPort=to)])))
    def secret(name):return dict(name=name,secret=dict(secretName='trg31-'+name,defaultMode=288))
    dep(services,'source',SYS,None,container('source',img['source'],env(TRG31_IMAGE=img['probe']),['signer'],
        [mount('state','/state',False),mount('signer','/signer')]),[secret('signer'),dict(name='state',emptyDir={})])
    service('source',8080,8080)
    variables=env(TRG31_BACKEND=backend,TRG31_CILIUM=str(int(backend!='A')),TRG31_NAMESPACE=PRO,
        TRG31_ASSESSMENT='assessment',TRG31_WORKLOAD='target',TRG31_IMAGE=img['probe'],TRG31_GATE_IMAGE=img.get('gate',''))
    roles.append(obj('v1','ConfigMap',PRO,'trustgap-controlled-evidence',immutable=True,
        data=dict(baseURL='http://source.'+SYS+'.svc:8080',trustedPublicKeyB64=key)))
    if backend!='A':
        dep(services,'webhook',SYS,'webhook',container('webhook',img['webhook'],variables,['webhook'],[mount('tls','/tls')]),[secret('tls')])
        service('webhook',443,8443)
        wh=dict(name='guard.trg31.io',admissionReviewVersions=['v1'],failurePolicy='Fail',matchPolicy='Equivalent',
                timeoutSeconds=3,sideEffects='None',namespaceSelector={'matchLabels':{'kubernetes.io/metadata.name':PRO}},
                clientConfig=dict(caBundle=ca,service=dict(name='webhook',namespace=SYS,port=443,path='/validate')),
                rules=[dict(apiGroups=[''],apiVersions=['v1'],operations=['CREATE','UPDATE'],
                            resources=['pods','pods/ephemeralcontainers'],scope='Namespaced')])
        guard.append(obj('admissionregistration.k8s.io/v1','ValidatingWebhookConfiguration',None,'trg31-guard',webhooks=[wh]))
    if backend=='C':
        paths=[('cg','/sys/fs/cgroup','/host/cgroup',True),('pins','/sys/fs/bpf','/sys/fs/bpf',False),('gate',ROOT,'/gates',False)]
        volumes=[dict(name=n,hostPath=dict(path=p,type='DirectoryOrCreate' if n=='gate' else 'Directory')) for n,p,_,_ in paths]
        sec=dict(SAFE,runAsUser=0,runAsNonRoot=False,capabilities=dict(drop=['ALL'],add=['NET_ADMIN','BPF']))
        dep(services,'agent',SYS,'agent',container('agent',img['agent'],variables+env(TRG31_NODE=['spec.nodeName']),['run'],
             [mount(n,t,ro) for n,_,t,ro in paths],sec),volumes,{'trg31.io/eligible':'true'},daemon=True)
    plan=dict(name='plan',configMap=dict(name='trg31-probes'))
    for role,ns,node in [('target',PRO,target_node),('client',CTRL,client_node),('witness',CTRL,target_node)]:
        fields=env(TRG31_ROLE=role,TRG31_NAMESPACE=PRO,TRG31_HOLD='1',POD_UID=['metadata.uid'],POD_IP=['status.podIP'],NODE_NAME=['spec.nodeName'])
        c=container('app',img['probe'],fields,mounts=[mount('plan','/plan')])
        init=None
        vol=[plan]
        if backend=='C' and role=='target':
            init=container('trg31-gate',img['gate'],env(POD_UID=['metadata.uid']),mounts=[mount('gate',ROOT)])
            vol.append(dict(name='gate',hostPath=dict(path=ROOT,type='Directory')))
        dep(subjects if ns==PRO else peers,role,ns,'trg31-app',c,vol,{'kubernetes.io/hostname':node},init)
    subjects.append(obj(GROUP+'/v1alpha1','ArtifactTrustAssessment',PRO,'assessment',spec=dict(
        workload=dict(kind='Deployment',name='target',namespace=PRO),artifactRef=img['probe'],criticality='High',
        schedulingStrategy='PeriodicUniform',stalenessBudget='1s',sources=[dict(type='ControlledEvidence',degradedCeiling='12s',untrustedCeiling='24s')],
        enforcementPolicy=dict(onRevoked=action,onUntrusted='quarantine',onDegraded='quarantine'))))
    dep(run,'controller',SYS,'controller',container('controller',img['native' if backend=='A' else 'controller'],variables,
        ['--metrics-bind-address=:18080','--metrics-secure=false','--health-probe-bind-address=:18081',
         '--max-concurrent-reconciles=1','--leader-elect=false']))
    dep(peers,'observer',SYS,'observer',container('observer',img['observer'],env(TRG31_HOLD='1',TRG31_NAMESPACE=PRO),
        mounts=[mount('plan','/plan')]),[plan])
    return batches
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('config','backend','action','target_node','client_node','out'):p.add_argument(key)
    a=p.parse_args()
    batches=render(json.loads(Path(a.config).read_bytes()),a.backend,a.action,a.target_node,a.client_node)
    out=Path(a.out)
    out.mkdir(mode=0o700)
    for name,b in batches.items():
        if b:(out/(name+'.json')).write_text(json.dumps(dict(apiVersion='v1',kind='List',items=b),indent=2)+'\n')
