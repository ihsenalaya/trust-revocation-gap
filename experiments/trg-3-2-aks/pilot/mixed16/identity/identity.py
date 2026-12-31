"""Create-only, independently signed scope for C16/A or C17/B. Run offline."""
import argparse, base64, json, os, re, sys, types
from copy import deepcopy
from datetime import datetime, timezone, timedelta
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

HERE=Path(__file__).resolve().parent
P=HERE.parents[1]
sys.path[:0]=[str(P/'second'),str(P/'direct'),str(P)]
import prepare as m
from prepare import OLD,PEERS,TAG,r,need
import parts
read=r.read
sha=r.sha
PROBE='d32-probes@sha256:168aea61abbc8fe13c7d9e0f3c48ecffdfbe6c07c6807d5c2a741870377200a8'
HISTORY={
 11:('5e76c4877cdd4b3bec22030a6c8e39818637da48c591ea0d620d95abac47d9f5',
     'd5318913022ec9ccb180dfff365d663d8724075e2eb451b3b39f02730a7c0e3e',
     'ec36073c98deacb78079b44f1559241f64e74297e13a22a41b2438e295507bff'),
 13:('95bfb87596e9bed1d7bffab5328568c0a58bcba9870c5f87d35dc608a3058731',
     'ec9ce4232ba790655a797541e6cba8239c9ab35eaf197c444b34e8a6206d646d',
     '90d3bd5e7602a251b41c2138aa7ac3d76ebbcf1cb7381e34653530fee8eb9f2c')}
HISTORY.update({
 14: ('ea4a1fac7d2754cf0acc4d6166b08b0ed5c2835b52247c574067929e30410cd9',
      'c1ad4f682f40128e1a0ce059b7937cd11f61db9a673c7d50f86bac38a7bda5b9',
      'bfc5e494e5fb0a5417e35e86aa8d4f518ff47ccb4b245f579abd6040f37d736b'),
 15: ('7bee1028e8cd73bb51a287e7f52040ae10b50a22ce8ccacfbcde1cf8a5826fc9',
      'c55a13ab23e0a3cabd866123ec7115119a1065acd4cc906862ff39627baa4782',
      'b53a949b4d00eb4e83261febc9d8d14743515d3a205ec79b2dc252a3de5d635d')
})
BASE13='721de47a1fc50d1c468d9094d955b615f2bd660a3304172078aaa1bd4c1ce141'
PUB=('signer_public','decision_public','agent_public')
EVID='trustgap-controlled-evidence'
PLAN='trg31-probes'
SEC=('trg31-signer','trg31-decision','trg31-agent')

def tag(n):return f'trg32-pilot-c-{n:02}'
def folder(w,n):return w/(tag(n)+'-run')
def packed(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'
def source(name):return (HERE/name).read_bytes().replace(b'\r\n',b'\n')
def sums(rows):return ''.join(f'{sha(v)}  {k}\n' for k,v in sorted(rows.items())).encode('ascii')
def pin(x):return dict(uid=x['metadata']['uid'],rv=x['metadata']['resourceVersion'],data=x['data'])
def checked(f,h):
    need(not f.is_symlink() and sha(f.read_bytes())==h,'historical input drift '+f.name)
    return read(f)


def prior(w,n,extra):
    d=folder(w,n)
    raw=parts.read(d/'reassembled/capture.tgz',16*1024*1024)
    if n==16:
        need(extra and sha(raw)==extra[0]==extra[1],'C16 copies required')
        prefix=read(d/'prefix.json')
        retry=read(d/'retry.json')
        need(retry['prefix_sha256']==sha((d/'prefix.json').read_bytes()),'C16 prefix')
    else:
        archive,pref,req=HISTORY[n]
        need(sha(raw)==archive,'pinned capture')
        prefix=checked(d/'prefix.json',pref)
        retry=checked(d/'retry.json',req)
    files=parts.unpack(raw)
    need(all((d/'reassembled/capture'/k).read_bytes()==v for k,v in files.items()),'copy mismatch')
    obj=lambda k:parts.load(files[k+'.json'])
    c,i,j,ata=obj('settings'),obj('inventory'),obj('journal'),obj('assessment')
    suffix={11:'',13:'-b',14:'-i14',15:'-i15',16:'-i16'}[n]
    target='target'+suffix
    dep=prefix['deployed'][target]
    run={11:OLD,13:tag(9),14:tag(14),15:tag(15),16:tag(16)}[n]
    need(obj('plan')['run']==tag(n) and c['run']==i['run']==run and prefix['inventory']==i and
         dep['uid']==i['workload_uid'] and ata['metadata']['uid']==i['assessment_uid'] and
         ata['metadata']['name']=='assessment'+suffix and ata['status']['trustState']=='REVOKED' and
         ata['spec']['artifactRef']==c['images']['probe'],'prior settings')
    cfg=dict(ClusterUID=i['cluster_uid'],NamespaceUID=i['namespace_uid'],Namespace=r.PRO,
             Workload=target,Image=c['images']['probe'],Backend='C',JournalNamespace=r.SYS,
             JournalName=run,JournalUID=i['journal_uid'],PublicKeyB64=c['decision_public'],
             SourceKeyB64=c['signer_public'])
    body=j['data']['record']
    scope=sha(b'TRG32/scope/v1\n'+json.dumps(cfg,separators=(',',':')).encode())
    pub=Ed25519PublicKey.from_public_bytes(base64.b64decode(c['decision_public'],validate=True))
    pub.verify(base64.b64decode(j['data']['signature'],validate=True),
               ('TRG32/decision/v1\n'+scope+'\n'+body).encode())
    rec=parts.load(body)
    bind=rec['Binding']
    need(rec['State']=='REVOKED' and rec['Action']=='quarantine' and bind['Image']==cfg['Image'] and
         bind['WorkloadUID']==dep['uid'] and bind['AssessmentUID']==i['assessment_uid'] and
         rec['KeyPin']==sha(json.dumps(c['signer_public']).encode()) and
         j['metadata']['uid']==i['journal_uid'] and j['metadata']['name']==run,'old denial')
    local=[]
    for name in ('trg31-anchor','trg31-decision'):
        o=obj(name)
        need(o['metadata']['name']==name+suffix,'old channel name')
        local.append(dict(name=name+suffix,**pin(o)))
    need(local[0]['data']['record']==body and local[1]['data']['state']=='REVOKED'
         and local[1]['data']['operational']=='applied','old channel')
    policies=[]
    for key in ('np','cnp'):
        o=obj(key); md=o['metadata']
        policies.append(dict(name=md['name'],uid=md['uid'],owners=md['ownerReferences'],labels=md['labels'],spec=o['spec']))
    value=dict(run=run,scope=run,workload=target,target=target,assessment='assessment'+suffix,
              uid=dep['uid'],journal=pin(j),local=local,archive_sha256=sha(raw),policies=policies,
              ata=dict(uid=i['assessment_uid'],generation=ata['metadata']['generation'],spec=ata['spec']))
    return value,dict(dep,owner=run),retry['prior_pods']+[obj('target')['metadata']['uid']],c


def basis(w,n,copies=None):
    need(n in (16,17),'new scope')
    c,i,ids,acl=m.baseline(folder(w,8))
    cert=x509.load_pem_x509_certificate(base64.b64decode(c['webhook_ca'],validate=True))
    need(cert.not_valid_after_utc>datetime.now(timezone.utc)+timedelta(minutes=30),'expired CA')
    base=checked(folder(w,13)/'basis.json',BASE13)['base']
    previous=[];pods=[];keys=set()
    for old in ([11,13,14,15] if n==16 else [11,13,14,15,16]):
        row,deploy,seen,oldcfg=prior(w,old,copies)
        previous.append(row)
        keys.update(oldcfg[k] for k in PUB)
        pods.extend(seen)
        name=row['workload']
        need(deploy['spec']['replicas']==0 and (old>=14 or
             base[name]['uid']==deploy['uid'] and base[name]['owner']==deploy['owner'] and
             (base[name]['template']==deploy['spec']['template'] if old==11 else base[name]['spec']==deploy['spec'])),
             'old target baseline')
        base[name]=deploy
    pods=list(dict.fromkeys(pods))
    need(len(pods)>=3 and all(re.fullmatch(r.UID,x) for x in pods),'past pods')
    labels=('cluster_uid','namespace_uid','system_uid','controls_uid')
    deployments=[dict(name=k,spec_hash=m.spec_hash(v['spec']),**v) for k,v in sorted(base.items())]
    b=dict(scope=tag(n),previous=previous,deployments=deployments,prior_pods=pods,
           **{k:i[k] for k in labels})
    return c,i,ids,acl,b,keys


def config(n,c,images,keys,public=None):
    prefix=c['images']['probe'].split('/')[0]+'/trg/'
    need(set(images)=={'control','agent','observer'} and
         all(v.startswith(prefix+'idle32-'+k+'@sha256:') and re.fullmatch(r'[a-f0-9]{64}',v.split(':')[-1])
             and len(v)==len(prefix+'idle32-'+k+'@sha256:')+64 for k,v in images.items()),
         'expected three pinned images')
    im=dict(c['images'],probe=prefix+PROBE,controller=images['control'],webhook=images['control'],
            agent=images['agent'],observer=images['observer'])
    need(len({v.split('@')[-1] for v in im.values()})==5 and im['source']==im['gate'],'image identities')
    cfg=dict(c,images=im,run=tag(n),nodes=c['nodes'][::1 if n==16 else -1])
    secrets=[]
    for field,name in zip(PUB,SEC):
        if public is None:
            seed,cfg[field]=r.key()
            data={'ed25519.seed' if field=='agent_public' else 'seed':seed}
            secrets.append(r.boot.secret(name[6:]+'-i'+str(n),data,'Opaque'))
        else:
            cfg[field]=public[field]
        need(len(base64.b64decode(cfg[field],validate=True))==32 and cfg[field] not in keys,'signing key collision')
        keys.add(cfg[field])
    return cfg,r.batch(secrets,tag(n))


def names(n):
    suffix='-i'+str(n)
    return {key:key+suffix for key in ('target','assessment',EVID,PLAN,'trg31-anchor','trg31-decision',
            'trustgap-quarantine-target','trg31-deny-target',*SEC)}


def adapt(spec,n):
    nm=names(n)
    for v in spec.get('volumes',[]):
        if v['name']=='plan':
            need(v['configMap']['name']==PLAN,'plan mount')
            v['configMap']['name']=nm[PLAN]
        if v['name'] in ('seed','decision','signer'):
            name=v['secret']['secretName']
            need(name in SEC,'unexpected key mount')
            v['secret']['secretName']=nm[name]
        if v['name']=='proofs':
            v['hostPath']['path']='/var/lib/trg32/'+tag(n)
    for e in spec['containers'][0].get('env',[]):
        if e['name'] in ('TRG31_WORKLOAD','TRG31_ASSESSMENT'):
            expected={'TRG31_WORKLOAD':'target','TRG31_ASSESSMENT':'assessment'}[e['name']]
            need(e['value']==expected,'workload binding')
            e['value']=nm[expected]


def attach_permit(spec,role,n,c):
    need(role in ('agent','retire','webhook','target','client') and c['run']==tag(n) and
         n in (16,17) and len(spec['containers'])==1,'receipt channel scope')
    co=spec['containers'][0]
    ops=[]
    def add(path,items,v):
        need(items and all(x['name']!=v['name'] for x in items),'duplicate channel')
        items.append(v)
        ops.append(dict(op='add',path='/spec/template/spec/'+path+'/-',value=deepcopy(v)))
    if role!='webhook':
        need(not any(x.get('mountPath')=='/app-auth' for x in co['volumeMounts']),'conflicting mount')
        add('volumes',spec['volumes'],dict(name='auth',hostPath=dict(path='/run/'+tag(n)+'-auth',type='DirectoryOrCreate')))
        mount=dict(name='auth',mountPath='/app-auth')
        if role in ('target','client'):
            mount['readOnly']=True
        add('containers/0/volumeMounts',co['volumeMounts'],mount)
    if role!='agent':
        add('containers/0/env',co['env'],dict(name='TRG32_AGENT_PUBLIC',value=c['agent_public']))
    return ops


def opening(n,c,acl):
    nm=names(n);run=tag(n)
    docs=r.opening(c,[])
    result=[]
    for group in ('10-access','15-journal'):
        for x in docs[group]['items']:
            if x['kind']=='ConfigMap':
                name=x['metadata']['name']
                need(name in (PLAN,EVID,run),'unexpected ConfigMap')
                x['metadata']['name']=nm.get(name,name)
                result.append(x)
    need(len(result)==5,'configmaps')
    dep,ata=docs['40-challenge']['items']
    dep['metadata']['name']=nm['target']
    ata['metadata']['name']=nm['assessment']
    ata['spec']['workload']['name']=nm['target']
    labels=dep['spec']['selector']['matchLabels']
    need(labels=={'app.kubernetes.io/name':'target',TAG:'target'} and
         dep['spec']['template']['metadata']['labels']==labels and dep['spec']['replicas']==0,'scope')
    for section in (dep['spec']['selector']['matchLabels'],dep['spec']['template']['metadata']['labels']):
        section[TAG]=nm['target']
    adapt(dep['spec']['template']['spec'],n)
    attach_permit(dep['spec']['template']['spec'],'target',n,c)
    rights=deepcopy(acl)
    for x in rights['items']:
        need(x['kind'] in m.ACCESS and x['metadata']['labels'][r.OWNER]==OLD,'roles')
        x['metadata']['labels'][r.OWNER]=run
        for rule in x.get('rules',[]):
            if 'resourceNames' in rule:
                rule['resourceNames']=[run if k==OLD else nm.get(k,k) for k in rule['resourceNames']]
    return r.batch(result+[dep,ata],run),rights


def bind(n,c,i,create,receipt,b,prior):
    need(receipt['kind']=='List' and len(receipt['items'])==7,'all creation receipts')
    nm=names(n);run=tag(n)
    objects={m.key(x):x for x in receipt['items']}
    seen={x.group() for x in re.finditer(r.UID,packed(b).decode())}|set(i['boots']+i['node_uids'])
    ids={}; probes={}
    for expected in create['items']:
        x=objects[m.key(expected)]; md=x['metadata'];u=md['uid'];name=md['name']
        need(re.fullmatch(r.UID,u) and u not in seen and md['resourceVersion'] and not md.get('deletionTimestamp')
             and not md.get('ownerReferences') and m.subset(expected,x),'fresh UID and specification')
        seen.add(u)
        if x['kind']=='ConfigMap':
            need(x['data']==expected['data'] and not x.get('binaryData') and
                 bool(x.get('immutable'))==(name==nm[EVID]),'config drift')
            if name==run:
                ids['journal_uid']=u
                journal=pin(x)
            elif name==nm[EVID]:
                evidence=pin(x)
            elif name==nm[PLAN]:
                probes[md['namespace']]=dict(uid=u,rv=md['resourceVersion'])
        elif x['kind']=='Deployment':
            need(md['generation']==1 and x.get('status',{}).get('replicas',0)==0,'target live')
            expected_spec=deepcopy(next(v['spec'] for v in b['deployments'] if v['name']=='target'))
            t=expected_spec['template']
            expected_spec['selector']['matchLabels'][TAG]=nm['target']
            t['metadata']['labels'][TAG]=nm['target']
            ps=t['spec']
            ps['containers'][0]['image']=c['images']['probe']
            ps['nodeSelector'][r.HOST]=c['nodes'][0]
            for v in ps['volumes']:
                if v['name']=='gate':v['hostPath']['path']='/run/'+run
            adapt(ps,n)
            attach_permit(ps,'target',n,c)
            need(x['spec']==expected_spec,'unexpected target mutation')
            dep=dict(uid=u,ns=r.PRO,spec=x['spec'])
            ids['workload_uid']=u
        elif x['kind']=='ArtifactTrustAssessment':
            need(md['generation']==1 and not x.get('status') and x['spec']==expected['spec'],'ATA not pristine')
            ids['assessment_uid']=u
            ata=x['spec']
    need(set(ids)==m.IDS and set(probes)=={r.SYS,r.PRO,r.CTRL},'missing binding')
    inv=dict(i,run=run,**ids)
    if n==17:
        for key in ('nodes','node_uids','boots'):inv[key]=i[key][::-1]
    docs=json.loads(packed(r.application(c,inv)))
    peers={}
    for k in ('20-services','50-control','60-witness'):
        for d in docs[k]['items']:
            if d['kind']=='Deployment':
                name=d['metadata']['name']
                adapt(d['spec']['template']['spec'],n)
                peers[name]=d
    need(set(peers)==PEERS,'technical inventory')
    for pod in docs['agent-template']['items']:
        s=pod['spec']
        adapt(s,n)
        attach_permit(s,s['serviceAccountName'],n,c)
        p,=[v for v in s['containers'][0]['volumeMounts'] if v['name']=='pins']
        need(p=={'name':'pins','mountPath':'/sys/fs/bpf','readOnly':False},'pin layout')
        p['mountPath']='/trg32-pins'
    return inv,probes,journal,evidence,dep,ata,peers,docs

def diff(a,b,path):
    need(type(a) is type(b),'model type')
    if type(a)==dict:
        need(set(a)==set(b),'model keys')
        for k in sorted(a):
            yield from diff(a[k],b[k],path+'/'+k.replace('~','~0').replace('/','~1'))
    elif type(a)==list:
        need(len(a)==len(b),'list size')
        for j,(u,v) in enumerate(zip(a,b)):yield from diff(u,v,path+'/'+str(j))
    elif a!=b:
        need(re.fullmatch('/spec/template/spec/(nodeSelector/kubernetes.io~1hostname|containers/0/(env/[0-9]+/value|image)|volumes/[0-9]+/(configMap/name|secret/secretName))',path),'unexpected patch '+path)
        yield path,a,b


def patches(old,new,b,live):
    need(live['kind']=='List' and len(live['items'])==6,'six peers')
    base={s['name']:s for s in b['deployments']}
    patch={};deployed={}
    for x in live['items']:
        md=x['metadata'];n=md['name'];v=base[n];state=x['status']
        need(n in PEERS and n not in patch and md['uid']==v['uid'] and md['resourceVersion'] and
             md['labels'][r.OWNER]==v['owner']==OLD and md['namespace']==v['ns'] and not md.get('deletionTimestamp')
             and not md.get('ownerReferences') and state['observedGeneration']==md['generation']
             and all(state.get(key,0)==0 for key in ('replicas','availableReplicas','readyReplicas','updatedReplicas','terminatingReplicas'))
             and x['apiVersion']=='apps/v1' and x['kind']=='Deployment' and x['spec']==v['spec'] and x['spec']['replicas']==0,'foreign or busy peer')
        spec=deepcopy(x['spec'])
        changes=list(diff(old[n]['spec'],new[n]['spec'],'/spec'))
        need(changes,'missing projected change')
        ops=[dict(op='test',path='/metadata/'+k,value=md[k]) for k in ('uid','resourceVersion')]
        ops.append(dict(op='test',path='/spec',value=x['spec']))
        for path,initial,result in changes:
            keys=path.split('/')[2:];t=spec
            for key in keys[:-1]:
                t=t[int(key) if isinstance(t,list) else key.replace('~1','/')]
            key=keys[-1].replace('~1','/')
            need(t[key]==initial,'mutation precondition')
            t[key]=result
            ops.append(dict(op='test',path=path,value=initial))
        ops.extend(dict(op='replace',path=path,value=result) for path,_,result in changes)
        patch[n]=dict(namespace=v['ns'],name=n,patch=ops)
        deployed[n]=dict(ns=v['ns'],uid=md['uid'],spec=spec)
    return patch,deployed


def plan(n):
    return m.plan().replace(b'trg31-probes-b',b'trg31-probes-i'+str(n).encode()).replace(b'target-b',b'target-i'+str(n).encode())


def generate(n,prior,i,b,acl,c,created,idle):
    create,rights=opening(n,c,acl)
    inv,probes,journal,evidence,dep,ata,peers,docs=bind(n,c,i,create,created,b,prior)
    patch,deployed=patches(m.old_peers(prior,i),peers,b,idle)
    for name in ('client','webhook'):
        more=attach_permit(peers[name]['spec']['template']['spec'],name,n,c)
        need(more==attach_permit(deployed[name]['spec']['template']['spec'],name,n,c),'peer channel')
        patch[name]['patch'].extend(more)
    target=names(n)['target'];run=tag(n)
    deployed[target]=dep
    p=dict(kind='mixed16/v1',scope=run,settings=c,inventory=inv,probes=probes,journal=journal,
           ata=ata,evidence=evidence,deployed=deployed,prior_state_sha256=sha(packed(b)),stage_sha256=sha(packed(patch)))
    request=dict(attempt=run,scope=run,revision='renewal3-mixed16',retry_of=None,
                 agent=c['images']['agent'],journal_uid=inv['journal_uid'],prior_pods=b['prior_pods'],prior_pod=b['prior_pods'][-1],
                 prefix_sha256=sha(packed(p)),prior_archive=b['previous'][-1]['archive_sha256'])
    docs={k:docs[k] for k in ('agent-template','30-guard')}
    docs.update(settings=c,inventory=inv,stage=patch,prefix=p,basis=b,retry=request,idle=idle,created=created)
    docs['10-rights']=rights
    docs['50-control']=r.batch([peers['controller']],run)
    docs['60-witness']=r.batch([peers[k] for k in ('client','witness','observer')],run)
    raw={k+'.json':packed(v) for k,v in docs.items()}
    raw.update({'plan.py':plan(n),'scope.sh':source('scope.sh')})
    return raw


def private(out,files):
    path=out.resolve()
    need(not path.is_relative_to(P.parents[2]),'outside source tree only')
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    for k,data in files.items():
        with (out/k).open('xb') as f:
            f.write(data);f.flush();os.fsync(f.fileno())


def seed(n,cfg,b,secrets,acl):
    create,_=opening(n,cfg,acl)
    raw={'basis.json':packed(b),'scope.sh':source('scope.sh'),'reserve.sh':source('reserve.sh'),
         'create-only.json':packed(create),'05-private.json':packed(secrets)}
    raw['SEED_SHA256SUMS']=sums(raw)
    raw['settings.json']=packed(cfg)
    return raw


def main():
    os.umask(0o077)
    ap=argparse.ArgumentParser()
    ap.add_argument('stage',choices=('seed','bind'))
    ap.add_argument('--root',required=True,type=Path)
    ap.add_argument('--n',required=True,type=int,choices=(16,17))
    ap.add_argument('--images',required=True,type=Path)
    ap.add_argument('--out',required=True,type=Path)
    ap.add_argument('--seed',type=Path)
    ap.add_argument('--receipts',type=Path)
    ap.add_argument('--copies16',nargs=2)
    a=ap.parse_args()
    prior,i,ids,acl,b,keys=basis(a.root,a.n,a.copies16)
    public=None if a.stage=='seed' else read(a.seed/'settings.json')
    c,sec=config(a.n,prior,read(a.images),keys,public)
    if a.stage=='seed':
        files=seed(a.n,c,b,sec,acl)
        private(a.out,files)
        print('reserve:',*(k for k in files if k!='settings.json'))
    else:
        need(c==public,'different pinned images')
        sec=read(a.seed/'05-private.json')
        expected=seed(a.n,c,b,sec,acl)
        need(all((a.seed/k).read_bytes()==v for k,v in expected.items()),'seed drift')
        need(len(sec['items'])==3,'expected private keys')
        for s,name,key in zip(sec['items'],SEC,PUB):
            raw=base64.b64decode(s['data']['ed25519.seed' if key=='agent_public' else 'seed'],validate=True)
            sk=Ed25519PrivateKey.from_private_bytes(raw)
            need(base64.b64decode(c[key],validate=True)==sk.public_key().public_bytes_raw() and
                 s['metadata']['name']==names(a.n)[name] and s['immutable'],'authority drift')
        files=generate(a.n,prior,i,b,acl,c,read(a.receipts/'created.json'),read(a.receipts/'idle.json'))
        private(a.out,files)
        print('prefix:',sha(files['prefix.json']))


if __name__=='__main__':main()
