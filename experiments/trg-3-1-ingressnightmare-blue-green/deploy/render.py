"""Offline Kubernetes renderer. No shell, API clients, credentials or automatic installation."""
import base64,json,re,sys,ssl
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from control.render import _config,NS,SYS,TRUST,ATA,RBAC,BLUE,GREEN,render as authority,gate,_obj as obj,_rule as rule
LABEL='trg31.io/target'
NET='networking.k8s.io'
AD='admissionregistration.k8s.io/v1'
def labels(name):
    return {LABEL:name,'app':name,'app.kubernetes.io/part-of':'trg31-bg'}
def vm(n,p,ro=True):
    return dict(name=n,mountPath=p,readOnly=ro)
def sec(n,t):
    return dict(name=n,secret=dict(secretName=t))
def env(data):
    return [dict(name=k,value=v)for k,v in data.items()]
def role(name,rules,accounts,global_read=False):
    ns=None if global_read else NS
    kind='ClusterRole' if global_read else 'Role'
    subjects=[dict(kind='ServiceAccount',name=k,namespace=s)for k,s in accounts]
    return [obj(RBAC+'/v1',kind,ns,name,rules=rules),
            obj(RBAC+'/v1',kind+'Binding',ns,name,roleRef=dict(apiGroup=RBAC,kind=kind,name=name),subjects=subjects)]
def svc(n,role,port,target):
    return obj('v1','Service',NS,n,spec=dict(type='ClusterIP',ipFamilyPolicy='SingleStack',ipFamilies=['IPv4'],
        selector={LABEL:role},ports=[dict(name='https' if port==443 else 'http',port=port,protocol='TCP',targetPort=target)]))
def validate(c):
    _config(c)
    if not re.fullmatch('[a-z](?:[a-z0-9-]{0,58}[a-z0-9])?',c['run']):raise ValueError('run')
    roots=set()
    for k in ('blue_ca','green_ca','guard_ca'):
        b=base64.b64decode(c.get(k,''),validate=True)
        if b.count(b'BEGIN CERTIFICATE')!=1:raise ValueError('CA')
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        try:ctx.load_verify_locations(cadata=b.decode('ascii'))
        except (ssl.SSLError,UnicodeError)as e:raise ValueError('CA')from e
        chain=ctx.get_ca_certs(binary_form=True)
        if len(chain)!=1 or ssl.DER_cert_to_PEM_cert(chain[0]).encode('ascii')!=b:raise ValueError('CA')
        roots.update(chain)
    if len(roots)!=3:raise ValueError('separate roots')
def web(c,stage):
    validate(c)
    if stage not in ('blue','suspend','green'):raise ValueError(stage)
    side='blue' if stage=='suspend' else stage
    # In suspended mode, the dedicated Service has no endpoints. Fail closed on dry-run too.
    return obj(AD,'ValidatingWebhookConfiguration',None,'trg31-bg-ingress',webhooks=[
        dict(name='ingresses.bg.trg31.io',failurePolicy='Fail',matchPolicy='Equivalent',timeoutSeconds=2,
             admissionReviewVersions=['v1'],sideEffects='None',namespaceSelector={'matchLabels':{'kubernetes.io/metadata.name':NS}},
             rules=[dict(apiGroups=[NET],apiVersions=['v1'],resources=['ingresses'],operations=['CREATE','UPDATE'],scope='Namespaced')],
             clientConfig=dict(caBundle=c[side+'_ca'],service=dict(name=stage+'-validation',namespace=NS,
                                   port=443,path='/networking/v1/ingresses')))])
def deployment(k,app,volumes,init=None):
    s=dict(serviceAccountName=k,automountServiceAccountToken=k in ('blue','green'),containers=[app],
           nodeSelector={'trg31.io/disposable':'true'},volumes=volumes,
           securityContext=dict(seccompProfile=dict(type='RuntimeDefault'),fsGroup=101),terminationGracePeriodSeconds=15)
    if init:s['initContainers']=[init]
    return obj('apps/v1','Deployment',NS,k,spec=dict(replicas=0,selector=dict(matchLabels={LABEL:k}),
               strategy=dict(type='Recreate'),template=dict(metadata=dict(labels=labels(k)),spec=s)))
def color(c,k):
    log='$msec $http_x_trg31_id $status $connection $connection_requests $request_time'
    cm={'allow-snippet-annotations':'false','proxy-next-upstream':'off','proxy-buffering':'off',
        'proxy-request-buffering':'off','log-format-upstream':log,'add-headers':NS+'/'+k+'-headers'}
    args=['--watch-namespace='+NS,'--ingress-class='+k,'--controller-class=trg31.test/'+k,
        '--election-id=trg-'+k,'--update-status=false','--watch-ingress-without-class=false',
        '--configmap='+NS+'/'+k,'--validating-webhook=:8443',
        '--validating-webhook-certificate=/usr/local/certificates/cert','--validating-webhook-key=/usr/local/certificates/key']
    app=dict(name='controller',image=c[k],imagePullPolicy='Never',command=['/nginx-ingress-controller'],args=args,
        env=[dict(name=v,valueFrom=dict(fieldRef=dict(fieldPath='metadata.'+f)))for v,f in [('POD_NAME','name'),('POD_NAMESPACE','namespace')]],
        ports=[dict(containerPort=p,name=n)for n,p in [('https',443),('validation',8443)]],
        volumeMounts=[vm('cert','/usr/local/certificates')],
        securityContext=dict(allowPrivilegeEscalation=False,runAsNonRoot=True,runAsUser=101,runAsGroup=82,
                             capabilities=dict(drop=['ALL'],add=['NET_BIND_SERVICE'])))
    vols=[sec('cert',k+'-validation')]
    if k=='blue':vols.append(dict(name='gate',hostPath=dict(path='/run/trg31-gates',type='DirectoryOrCreate')))
    path=dict(path='/',pathType='Prefix',backend=dict(service=dict(name='backend',port=dict(number=8080))))
    host='shop.trg.invalid'
    ata=dict(workload=dict(kind='Deployment',namespace=NS,name=k),artifactRef=c[k],criticality='High',
             schedulingStrategy='PeriodicUniform',stalenessBudget='1s',
             sources=[dict(type='ControlledEvidence',degradedCeiling='12s',untrustedCeiling='24s')],
             enforcementPolicy=dict(onRevoked='quarantine',onDegraded='audit',onUntrusted='audit'))
    return [obj('v1','ConfigMap',NS,k,data=cm),obj('v1','ConfigMap',NS,k+'-headers',data={'X-Trg31-Pool':k}),
            obj(NET+'/v1','IngressClass',None,k,spec=dict(controller='trg31.test/'+k)),
            svc(k,k,443,443),svc(k+'-validation',k,443,8443),
            deployment(k,app,vols,gate(c)if k=='blue'else None),
            obj(TRUST+'/v1alpha1','ArtifactTrustAssessment',NS,k,spec=ata),
            obj(NET+'/v1','Ingress',NS,k,spec=dict(ingressClassName=k,tls=[dict(secretName=k+'-tls',hosts=[host])],
                 rules=[dict(host=host,http=dict(paths=[path]))]))]
def helper(c,k):
    proxy=k=='proxy'
    vols,mounts=[],[]
    if proxy:
        vols=[sec('cert','proxy-tls'),dict(name='cmd',emptyDir={}),dict(name='acks',emptyDir={})]
        mounts=[vm('cert','/tls'),vm('cmd','/routing/commands',False),vm('acks','/routing/acks',False)]
    app=dict(name='app',image=c['bench'],imagePullPolicy='Never',
             command=['/usr/bin/python3','-I','-B','-S','/opt/bg/traffic/serve.py','pod','stable'if proxy else'backend'],
             env=env(dict(TRG31_BG_VERIFIED='1',TRG31_BG_RUN=c['run'],TRG31_BG_MODE='switch')),volumeMounts=mounts,
             securityContext=dict(runAsNonRoot=True,runAsUser=65532,readOnlyRootFilesystem=True,
                                  allowPrivilegeEscalation=False,capabilities=dict(drop=['ALL'])))
    return [deployment(k,app,vols),svc(k,k,443,8443) if proxy else svc(k,k,8080,8080)]
def agent(c):
    host=[('gates','/run/trg31-gates','/gates',False),('cg','/sys/fs/cgroup','/host/cgroup',True),
          ('bpf','/sys/fs/bpf','/sys/fs/bpf',False)]
    mounts=[vm(n,m,ro)for n,p,m,ro in host]
    volumes=[dict(name=n,hostPath=dict(path=p,type='DirectoryOrCreate'if n=='gates'else'Directory'))for n,p,m,ro in host]
    cfg=env(dict(TRG_BG_BACKEND=c['arm'],TRG31_NAMESPACE=NS,TRG31_ASSESSMENT='blue',TRG31_WORKLOAD='blue',
                TRG31_IMAGE=c['blue'],TRG31_GATE_IMAGE=c['control'],TRG31_BENCH_IMAGE=c['bench']))
    cfg.append(dict(name='TRG31_NODE',valueFrom=dict(fieldRef=dict(fieldPath='spec.nodeName'))))
    ctr=dict(name='agent',image=c['agent'],imagePullPolicy='Never',command=['/trg-agent'],args=['run'],env=cfg,volumeMounts=mounts,
             securityContext=dict(allowPrivilegeEscalation=False,runAsUser=0,readOnlyRootFilesystem=True,
               capabilities=dict(drop=['ALL'],add=['BPF','NET_ADMIN']),seccompProfile=dict(type='RuntimeDefault')))
    ds=dict(serviceAccountName='agent',nodeSelector={'trg31.io/disposable':'true'},volumes=volumes,containers=[ctr])
    return [obj('v1','ServiceAccount',SYS,'agent'),*role('trg31-agent',[
        rule('','pods','get list'),rule('apps','replicasets','get'),rule('apps','deployments','get',['blue','proxy','backend']),
        rule(TRUST,ATA,'get',['blue']),rule('','configmaps','get',['trg31-anchor-blue','trg31-decision-blue']),
        rule('','configmaps','watch',['trg31-anchor-blue'])],[('agent',SYS)]),
        obj('apps/v1','DaemonSet',SYS,'agent',spec=dict(selector=dict(matchLabels=dict(app='agent')),
         template=dict(metadata=dict(labels=dict(app='agent')),spec=ds)))]
def render(c):
    validate(c)
    auth=authority(c)
    accts=[('blue',NS),('green',NS)]
    rs=[rule('',k,'get list watch')for k in ('pods','configmaps','secrets','services','endpoints')]
    rs += [rule(NET,'ingresses','get list watch'),rule('discovery.k8s.io','endpointslices','get list watch'),
           rule('coordination.k8s.io','leases','create get update'),rule('','events','create patch')]
    # Only on an isolated, credential-free disposable API server.
    ls=[rule(NET,'ingressclasses','get list watch'),rule('','namespaces','get list watch'),rule('','nodes','get list watch')]
    docs=[obj('v1','Namespace',None,n)for n in (NS,SYS)]
    docs += [obj('v1','ServiceAccount',NS,k)for k in ('blue','green','backend','proxy')]
    docs += role('trg31-ingress',rs,accts)+role('trg31-class-reader',ls,accts,True)+auth+agent(c)
    docs += [svc('suspend-validation','never',443,8443)]
    docs += helper(c,'backend')+helper(c,'proxy')+color(c,'blue')+color(c,'green')+[web(c,'blue')]
    for x in docs:
        x['metadata'].setdefault('labels',{})['trg31.io/run']=c['run']
        if x['kind'] in ('Deployment','DaemonSet'):
            x['spec']['template']['spec']['nodeSelector']={'trg31.io/disposable':'true','kubernetes.io/os':'linux','kubernetes.io/arch':'amd64'}
        if x['kind']=='DaemonSet':x['spec']['updateStrategy']=dict(type='OnDelete')
    return docs
if __name__=='__main__':
    c=json.loads(Path(sys.argv[1]).read_bytes())
    print(json.dumps(web(c,sys.argv[2]) if len(sys.argv)>2 else dict(apiVersion='v1',kind='List',items=render(c)),indent=2))
