"""Produce a single namespace bundle for the private Flux qualification."""
import json,sys,hashlib
from pathlib import Path
src=Path(__file__).parent
ns='trg-q1'
image='mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545'
roles=['target','witness','client','collector']
def resource(kind,name,version='v1',labels=None,**kw):
    meta=dict(namespace=ns,name=name)
    if labels:meta.update(labels=labels)
    if name in ('q1-fence','trustgap-controlled-evidence'):meta['annotations']={'kustomize.toolkit.fluxcd.io/ssa':'IfNotPresent'}
    return dict(apiVersion=version,kind=kind,metadata=meta,**kw)
def sel(*roles):
    return dict(matchExpressions=[dict(key='trg-role',operator='In',values=list(roles))])
def pod(*roles):return dict(podSelector=sel(*roles))
def port(v,p='TCP'):return dict(port=v,protocol=p)
def network(name,selector,**p):
    return resource('NetworkPolicy',name,'networking.k8s.io/v1',spec=dict(podSelector=selector,**p))
def egress(*ports,to):
    return dict(to=to,ports=list(ports))
def bundle():
    all=[]
    sa='q1-collector'
    rbac='rbac.authorization.k8s.io'
    for name in [sa,'q1-producer']:
        all.append(resource('ServiceAccount',name,automountServiceAccountToken=False))
    all.append(resource('ConfigMap','trustgap-controlled-evidence',data=dict(phase='trg-q1')))
    all.append(resource('Role','q1-measure',rbac+'/v1',rules=[
        dict(apiGroups=[''],resources=['configmaps'],resourceNames=['trustgap-controlled-evidence'],verbs=['get','update']),
        dict(apiGroups=[''],resources=['pods'],resourceNames=['q1-'+r for r in roles[:3]],verbs=['get']),
        dict(apiGroups=['networking.k8s.io'],resources=['networkpolicies'],resourceNames=['q1-fence'],verbs=['get','patch'])]))
    all.append(resource('RoleBinding','q1-measure',rbac+'/v1',roleRef=dict(apiGroup=rbac,kind='Role',name='q1-measure'),
        subjects=[dict(kind='ServiceAccount',name=sa,namespace=ns)]))
    all.append(resource('PersistentVolumeClaim','q1-evidence',spec=dict(accessModes=['ReadWriteOnce'],
        storageClassName='managed-csi',resources=dict(requests=dict(storage='72Gi')))))
    all.append(resource('Service','q1-log',spec=dict(type='ClusterIP',selector={'trg-role':'collector'},ports=[dict(port=8079,targetPort=8079)])))
    dns=egress(port(53),port(53,'UDP'),to=[dict(namespaceSelector=dict(matchLabels={'kubernetes.io/metadata.name':'kube-system'}),podSelector=dict(matchLabels={'k8s-app':'kube-dns'}))])
    spool=egress(port(8079),to=[pod('collector')])
    app=egress(port(8080),to=[pod('target','witness')])
    all.extend([
        network('q1-out',sel('target','witness'),policyTypes=['Egress'],egress=[dns,spool]),
        network('q1-client',sel('client'),policyTypes=['Ingress','Egress'],ingress=[],egress=[dns,spool,app]),
        network('q1-fence',dict(matchLabels={'trg-role':'disabled'}),policyTypes=['Ingress'],ingress=[]),
        network('q1-sink',sel('collector'),policyTypes=['Ingress','Egress'],ingress=[{'from':[pod(*roles[:3])],'ports':[port(8079)]}],
            egress=[dns,egress(port(443),port(6443),to=[{'ipBlock':{'cidr':'0.0.0.0/0','except':['169.254.0.0/16','10.184.0.0/16']}}])])
    ])
    sources=['run.py','effect/policy.py','effect/verify_subject.py','spool/dual.py','traffic/traffic.py','traffic/replay.py']
    pins={Path(p).name:hashlib.sha256((src/p).read_bytes()).hexdigest() for p in sources}
    bootstrap=("import hashlib,pathlib,runpy; h="+repr(pins)+"; "
               "all(hashlib.sha256(pathlib.Path('/code',p).read_bytes()).hexdigest()==v for p,v in h.items()) or __import__('sys').exit(71); "
               "runpy.run_path('/code/run.py',run_name='__main__')")
    for role in roles:
        coll=role=='collector'
        vols=[dict(name='code',configMap=dict(name='q1-code'))]
        mounts=[dict(name='code',mountPath='/code',readOnly=True)]
        env=[dict(name='ROLE',value=role),dict(name='POD_UID',valueFrom=dict(fieldRef=dict(fieldPath='metadata.uid')))]
        if coll:
            for n in ('TRG_PRIMARY','TRG_SECONDARY','TRG_PRIMARY_CLIENT_ID','TRG_SECONDARY_CLIENT_ID','AZURE_TENANT_ID','REVISION'):
                env.append(dict(name=n,value='$'+'{'+n+'}'))
            vols.extend([dict(name='azure',projected=dict(sources=[dict(serviceAccountToken=dict(audience='api://AzureADTokenExchange',expirationSeconds=3600,path='token'))])),
                dict(name='evidence',persistentVolumeClaim=dict(claimName='q1-evidence'))])
            mounts.extend([dict(name='azure',mountPath='/var/run/trg/azure',readOnly=True),dict(name='evidence',mountPath='/evidence')])
        def term(r):return dict(requiredDuringSchedulingIgnoredDuringExecution=[dict(labelSelector=sel(r),topologyKey='kubernetes.io/hostname')])
        affinity={}
        if role=='target':affinity['podAntiAffinity']=term('client')
        elif role=='client':affinity['podAntiAffinity']=term('target')
        elif role=='witness':affinity['podAffinity']=term('target')
        elif coll:affinity['podAffinity']=term('client')
        spec=dict(automountServiceAccountToken=coll,serviceAccountName=sa if coll else 'q1-producer',enableServiceLinks=False,
            activeDeadlineSeconds=840,restartPolicy='Never',terminationGracePeriodSeconds=10,
            securityContext=dict(runAsNonRoot=True,runAsUser=10001,runAsGroup=10001,fsGroup=10001,seccompProfile=dict(type='RuntimeDefault')),
            containers=[dict(name='measure',image=(',imagePullPolicy='IfNotPresent',command=['python3','-I','-B','-S','-c',bootstrap],
                 resources=dict(requests=dict(cpu='150m',memory='128Mi'),limits=dict(cpu='1',memory='512Mi')),
                 env=env,volumeMounts=mounts,securityContext=dict(allowPrivilegeEscalation=False,readOnlyRootFilesystem=True,capabilities=dict(drop=['ALL'])))],
             volumes=vols)
        if affinity:spec['affinity']=affinity
        all.append(resource('Pod','q1-'+role,labels={'trg-role':role},spec=spec))
    config=dict(apiVersion='kustomize.config.k8s.io/v1beta1',kind='Kustomization',namespace=ns,resources=['objects.yaml'],
        configMapGenerator=[dict(name='q1-code',files=sources)],generatorOptions=dict(disableNameSuffixHash=True,immutable=True))
    return {'objects.yaml':'\n---\n'.join(json.dumps(r,separators=(',',':'),sort_keys=True) for r in all)+'\n',
            'kustomization.yaml':json.dumps(config,sort_keys=True,indent=2)+'\n'}
if __name__=='__main__':
    for name,data in bundle().items():
        if sys.argv[1:]==['--check']:
            if (src/name).read_bytes()!=data.encode():raise SystemExit(1)
        else:
            print("Q1RENDER",name,hashlib.sha256(data.encode()).hexdigest(),flush=True)
            import base64
            b=base64.b64encode(data.encode()).decode()
            for i in range(0,len(b),1600):print("Q1PAYLOAD",name,i,b[i:i+1600],flush=True)
+'{TRG_DECISION_IMAGE}' if coll else image),imagePullPolicy='IfNotPresent',command=['python3','-I','-B','-S','-c',bootstrap],
                 resources=dict(requests=dict(cpu='150m',memory='128Mi'),limits=dict(cpu='1',memory='512Mi')),
                 env=env,volumeMounts=mounts,securityContext=dict(allowPrivilegeEscalation=False,readOnlyRootFilesystem=True,capabilities=dict(drop=['ALL'])))],
             volumes=vols)
        if affinity:spec['affinity']=affinity
        all.append(resource('Pod','q1-'+role,labels={'trg-role':role},spec=spec))
    config=dict(apiVersion='kustomize.config.k8s.io/v1beta1',kind='Kustomization',namespace=ns,resources=['objects.yaml'],
        configMapGenerator=[dict(name='q1-code',files=sources)],generatorOptions=dict(disableNameSuffixHash=True,immutable=True))
    return {'objects.yaml':'\n---\n'.join(json.dumps(r,separators=(',',':'),sort_keys=True) for r in all)+'\n',
            'kustomization.yaml':json.dumps(config,sort_keys=True,indent=2)+'\n'}
if __name__=='__main__':
    for name,data in bundle().items():
        if sys.argv[1:]==['--check']:
            if (src/name).read_bytes()!=data.encode():raise SystemExit(1)
        else:
            print("Q1RENDER",name,hashlib.sha256(data.encode()).hexdigest(),flush=True)
            import base64
            b=base64.b64encode(data.encode()).decode()
            for i in range(0,len(b),1600):print("Q1PAYLOAD",name,i,b[i:i+1600],flush=True)
