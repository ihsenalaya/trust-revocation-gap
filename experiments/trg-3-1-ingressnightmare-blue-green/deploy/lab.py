"""Narrow one-stage executor. Local, offline kind only. No cluster provisioning or broad delete.
Requires an independently reviewed, private lab receipt. No receipt is shipped.
"""
import base64,fcntl,hashlib,ipaddress,json,os,re,subprocess,sys,time
from pathlib import Path
from urllib.parse import urlparse
sys.path.insert(0,str(Path(__file__).resolve().parent))
import render,preflight
from preflight import need
from render import NS,SYS,LABEL
ROOT=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def dump(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def logged(f,x):
    f.write(dump(x)+b'\n')
    f.flush()
    os.fsync(f.fileno())
def key(o):return (o['kind'],o['metadata'].get('namespace',''),o['metadata']['name'])
def resource(o):
    k,ns,n=key(o)
    group=o['apiVersion'].split('/')[0]if '/'in o['apiVersion']else''
    return k.lower()+('.'+group if group else '')+'/'+n
def channel(run,order):
    """Fixed command executed only in the known proxy. Does not read the environment or any Secret."""
    action={1:'revoke',2:'switch',3:'retire'}[order]
    need(re.fullmatch('[a-z][a-z0-9-]{0,59}',run),'run')
    obj=dict(run=run,seq=order,action=action)
    code="""import json,sys,pathlib,time
sys.path.insert(0,'/opt/bg/traffic')
import spec as s
o=json.loads(sys.argv[1])
k='%06d.json'%o['seq']
p=pathlib.Path('/routing/commands')/k
if not p.exists():s.publish(p,o)
s.check(s.read(p)==o,'collision')
a=pathlib.Path('/routing/acks')/k
until=time.monotonic()+1
while not a.exists() and time.monotonic()<until:time.sleep(.005)
d=s.read(a)
s.check(all(v==d[key]for key,v in o.items()),'ack')
print(json.dumps(d))
"""
    return ['/usr/bin/python3','-I','-B','-S','-c',code,dump(obj).decode()]
class Lab:
    def __init__(self,src,seal):
        self.lock=self.f=None
        try:self.open_lab(src,seal)
        except BaseException:
            self.close()
            raise
    def close(self):
        for h in (self.lock,self.f):
            if h is not None:h.close()
    def open_lab(self,src,seal):
        self.src=src.resolve(strict=True)
        need(self.src.stat().st_mode&0o077==0,'private directory')
        self.lock=(src/'experiment.lock').open('a')
        fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        a=(src/'permit.json').read_bytes()
        need(sha(a)==seal,'out-of-band inventory pin')
        p=self.p=json.loads(a)
        need(time.time_ns()<p['valid_until_ns'] and p['run']==p['config']['run'],'permit expired')
        need(all(p.get(k)is True for k in ('explicitly_authorized','disposable','dedicated','air_gapped',
             'internal_only','no_cloud','no_foreign_workloads','no_host_network','spare_capacity','images_verified',
             'backup_verified','runtime_qualified','clock_qualified','cilium_qualified','hooks_qualified','sole_collector')),'preconditions')
        need(p['uid_sha256']!=p['protected_uid_sha256'] and p['inventory']!=json.loads((ROOT/'checks/target.json').read_bytes())['inventory'],'historic')
        need(re.fullmatch('kind-trg31-bg-[a-z0-9-]{1,28}',p['context']),'dedicated context only')
        need(preflight.audit(src)['local_ok'],'physical reserve')
        clock=(src/'clock.jsonl').read_bytes()
        need(sha(clock)==p['clock_sha256'],'clock pin')
        preflight.clock([json.loads(l)for l in clock.splitlines()])
        cfg=src/'access.json'
        need(cfg.stat().st_mode&0o077==0 and sha(cfg.read_bytes())==p['access_sha256'],'credential scope')
        k=json.loads(cfg.read_bytes())
        need(len(k['clusters'])==len(k['contexts'])==len(k['users'])==1 and k['contexts'][0]['name']==p['context'],'single context')
        cl=k['clusters'][0]['cluster']
        need(set(cl)=={'certificate-authority-data','server'} and set(k['users'][0]['user'])=={'client-certificate-data','client-key-data'},'static TLS only')
        u=urlparse(cl['server'])
        need(u.scheme=='https'and ipaddress.ip_address(u.hostname).is_loopback and u.port and cl['server']==p['server'],'endpoint')
        self.cmd=['kubectl','--kubeconfig',str(cfg),'--context',p['context'],'--request-timeout=5s']
        self.docs=render.render(p['config'])
        need(sha(dump(self.docs))==p['render_sha256'],'manifest pin')
        need(len(set(p['containers']))==3,'kind nodes')
        for cid in p['containers']:
            need(re.fullmatch('[0-9a-f]{64}',cid),'container')
            x=json.loads(preflight.cmd('docker','inspect',cid))[0]
            need(x['Id']==cid and x['State']['Running'] and x['Config']['Labels']['io.x-k8s.kind.cluster']==p['context'][5:],'container owner')
            need(sha(dump(x['Mounts']))==p['containers'][cid] and x['NetworkSettings']['Networks'],'node volumes')
            for n in x['NetworkSettings']['Networks'].values():
                need(json.loads(preflight.cmd('docker','network','inspect',n['NetworkID']))[0]['Internal'],'network')
        self.f=(src/'objects.jsonl').open('a+b')
        self.f.seek(0)
        self.owned={}
        for line in self.f:
            x=json.loads(line)
            need(x['run']==p['run'],'journal scope')
            if x['type']=='created':self.owned[tuple(x['key'])]=x['uid']
        self.verify()
    def raw(self,args,data=None):
        out=subprocess.run(self.cmd+args,input=data or b'',timeout=9,capture_output=True,env={'PATH':os.environ['PATH'],'HOME':str(self.src)})
        if out.returncode:raise RuntimeError('API refused, response SHA256 '+sha(out.stderr))
        return json.loads(out.stdout)
    def verify(self):
        need(time.time_ns()<self.p['valid_until_ns'] and sha((self.src/'access.json').read_bytes())==self.p['access_sha256'],'expired/changed')
        ns=self.raw(['get','namespace','kube-system','-o','json'])
        need(sha(ns['metadata']['uid'].encode())==self.p['uid_sha256'],'cluster identity')
        nodes=self.raw(['get','nodes','-o','json'])['items']
        need(len(nodes)==3 and {x['metadata']['name']:x['metadata']['uid']for x in nodes}==self.p['nodes'],'nodes')
        for node in nodes:
            cond={x['type']:x['status']for x in node['status']['conditions']}
            need(cond['Ready']=='True'and all(cond[k]=='False'for k in ('DiskPressure','MemoryPressure','PIDPressure')),'node health')
        need(preflight.free_space(self.src),'reserve')
    def live(self,o):
        k,ns,n=key(o)
        need(key(o)in self.owned,'unowned')
        x=self.raw(['get',resource(o),'-o','json']+(['-n',ns]if ns else []))
        need(x['metadata']['uid']==self.owned[key(o)] and not x['metadata'].get('deletionTimestamp'),'replacement')
        return x
    def create(self,o):
        self.verify()
        if key(o)in self.owned:
            self.live(o)
            return
        need(o['kind']!='Secret' or o['metadata']['namespace']in (NS,SYS),'secret namespace')
        rec=dict(run=self.p['run'],key=key(o),manifest=sha(dump(o)),before=time.monotonic_ns())
        logged(self.f,dict(rec,type='start'))
        x=self.raw(['create','--validate=strict','-f','-','-o','json'],dump(o))
        need(key(o)==key(x),'unexpected object')
        self.owned[key(o)]=x['metadata']['uid']
        logged(self.f,dict(rec,type='created',uid=x['metadata']['uid'],after=time.monotonic_ns()))
    def patch(self,o,path,value):
        self.verify()
        x=self.live(o)
        m=x['metadata']
        r=[dict(op='test',path='/metadata/'+k,value=m[k])for k in ('uid','resourceVersion')]
        r.append(dict(op='replace',path=path,value=value))
        ack=self.raw(['patch',resource(o),'--type=json','-p',dump(r).decode(),'-o','json']+(['-n',m['namespace']]if 'namespace'in m else []))
        need(ack['metadata']['uid']==m['uid'],'wrong update')
        logged(self.f,dict(run=self.p['run'],type='patch',key=key(o),rv=ack['metadata']['resourceVersion'],patch=sha(dump(r)),at=time.monotonic_ns()))
    def step(self,action):
        run=self.p['run']
        index={key(x):x for x in self.docs}
        def get(kind,name,ns=NS):return index[kind,ns,name]
        guard=get('ValidatingWebhookConfiguration','trg31-bg-guard','')
        check=get('ValidatingWebhookConfiguration','trg31-bg-ingress','')
        if action=='prepare':
            for o in self.docs[:2]:self.create(o)
            raw=(self.src/'secrets.json').read_bytes()
            need(sha(raw)==self.p['secrets_sha256'],'private PKI')
            secrets=json.loads(raw)
            need(len(secrets)==6 and {key(x)for x in secrets}=={('Secret',SYS,'guard-tls')}|{('Secret',NS,n)for n in ('proxy-tls','blue-tls','green-tls','blue-validation','green-validation')},'secret inventory')
            for o in secrets:self.create(o)
            for o in self.docs[2:]:
                if o not in [guard,check]:self.create(o)
        elif action=='guard':
            for name in ('controller','guard'):
                d=self.live(get('Deployment',name,SYS))
                need(d['status'].get('availableReplicas')==1,'system not ready')
            ds=self.live(get('DaemonSet','agent',SYS))
            need(ds['status']['numberReady']==ds['status']['desiredNumberScheduled']==2,'agents')
            self.create(guard)
        elif action=='validation':self.create(check)
        elif action in ('suspend','green-validation'):
            self.live(guard)
            target='suspend'if action=='suspend'else'green'
            x=self.live(check)['webhooks'][0]['clientConfig']['service']['name']
            need(x in (target+'-validation','blue-validation','suspend-validation'),'one way')
            self.patch(check,'/webhooks',render.web(self.p['config'],target)['webhooks'])
        elif action in ('route1','route2','route3'):
            self.live(get('Deployment','proxy'))
            pod=self.raw(['get','pod','-n',NS,'-l',LABEL+'=proxy','-o','json'])['items']
            need(len(pod)==1 and pod[0]['metadata']['uid']==self.p['proxy_uid'],'proxy identity')
            ack=self.raw(['exec','-n',NS,pod[0]['metadata']['name'],'-c','app','--',*channel(run,int(action[-1]))])
            need(ack['run']==run and ack['seq']==int(action[-1]),'bad acknowledgement')
            logged(self.f,dict(type='route',run=run,ack=ack))
        elif action in ('issue-prepare','issue-drain','issue-full'):
            self.live(guard)
            prior=self.owned.get(('ConfigMap',NS,'trg31-rule'))
            mode=action.removeprefix('issue-')
            scope=dict(run=run,namespace=NS,attestationSHA256=self.p['attestation_sha256'],drainAllowed=self.p['drain_allowed'])
            need(scope['attestationSHA256']==sha((self.src/'provenance.json').read_bytes()),'attestation')
            for k in ('blue','green'):
                dep=self.live(get('Deployment',k))
                ata=self.live(get('ArtifactTrustAssessment',k))
                svc=self.live(get('Service',k+'-validation'))
                img=self.p['config'][k]
                need(dep['spec']['template']['spec']['containers'][0]['image']==img==ata['spec']['artifactRef'],'digest drift')
                scope[k]=dict(image=img,deploymentUID=dep['metadata']['uid'],serviceUID=svc['metadata']['uid'],assessmentUID=ata['metadata']['uid'])
            sc=self.src/'scope.json'
            if not sc.exists():
                with sc.open('xb')as f:
                    f.write(dump(scope))
                    f.flush()
                    os.fsync(f.fileno())
            need(sc.read_bytes()==dump(scope),'lost scope')
            exe=self.src/'trg-bg'
            inputs=json.loads((ROOT/'checks/build-inputs.json').read_bytes())
            need(sha(exe.read_bytes())==inputs['control']['files']['trg-bg'],'issuer not pinned')
            cm=json.loads(preflight.cmd(str(exe),'issue',str(sc),str(self.src/'seed.ed25519'),mode))
            if prior:
                previous=json.loads(base64.b64decode(self.live(cm)['data']['payload'],validate=True))
                order=['prepare','drain','full']
                need(previous['scope']==scope and order.index(mode)>=order.index(previous['mode']),'rollback')
                self.patch(cm,'/data',cm['data'])
            else:
                need(mode=='prepare','no baseline')
                self.create(cm)
        elif action in ('start-blue','start-green','start-backend','start-proxy'):
            side=action.removeprefix('start-')
            self.live(guard)
            obj=get('Deployment',side)
            ds=self.live(obj)['spec']
            need(ds['selector']==obj['spec']['selector']and ds['replicas']==0,'not a fresh workload')
            if side in ('blue','green'):
                for name in ('trg31-anchor-','trg31-decision-'):
                    cm=self.raw(['get','configmap',name+side,'-n',NS,'-o','json'])
                    if name=='trg31-anchor-':
                        need(json.loads(cm['data']['record'])['State']=='TRUSTED','not trusted')
                    else:need(cm['data']['operational']=='applied','not reconciled')
            self.patch(obj,'/spec/replicas',1)
        elif action in ('probe-blue','probe-green'):
            self.live(check)
            k=action.removeprefix('probe-')
            o=self.live(get('Ingress',k))
            ack=self.raw(['annotate','--dry-run=server','--overwrite','-n',NS,'ingress/'+k,
                          'trg31.io/probe='+run,'-o','json'])
            need(ack['metadata']['uid']==o['metadata']['uid'],'dry run identity')
            logged(self.f,dict(type='dry-run',run=run,color=k,at=time.monotonic_ns(),validated_by_green=None))
        elif action=='retire-blue':
            need(self.p['verified_backup']and self.p['end_window'] and self.p['preserved_live_probes'],'evidence first')
            o=get('Deployment','blue')
            d=self.live(o)['spec']
            need(d['selector']==o['spec']['selector'] and d['template']['spec']['containers'][0]['image']==render.BLUE,'shared or wrong workload')
            self.patch(o,'/spec/replicas',0)
        else:raise ValueError('unknown stage')
if __name__=='__main__':
    os.umask(0o077)
    session=Lab(Path(sys.argv[1]),sys.argv[2])
    try:session.step(sys.argv[3])
    finally:session.close()
