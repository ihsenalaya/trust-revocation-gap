"""One explicit AKS action on an already isolated, pre-installed private laboratory.

The lab operator supplies signed inventory and approval. This module has no signer,
installer, automatic go-ahead, infrastructure command or credential interface.
"""
import base64, copy, datetime as dt, hashlib, json, re, subprocess, sys, time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BASE=Path(__file__).resolve().parents[4]/'trg-3-1-ingressnightmare-blue-green'
NS,SYS='trg31-bg','trg31-bg-system'
RUN='trg31.io/run'
SIDE='trg31.io/target'
VERSION='19d3b7bb60a951c29bf20e89963715da3588b602'
ACTIONS={'scope','issue-prepare','issue-drain','issue-full','validation','suspend','green-validation',
         'route1','route2','route3','probe-blue','probe-green','start-blue','start-green',
         'start-backend','start-proxy','retire-blue'}
MODES=('prepare','drain','full')
def need(x,key):
    if not x: raise ValueError(key)
def sha(b):return hashlib.sha256(b).hexdigest()
def pairs(values):
    out=dict(values)
    need(len(out)==len(values),'duplicate key')
    return out
def load(raw):
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda k:need(False,'constant'))
def dump(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def decode(s):
    data=base64.b64decode(s,validate=True)
    need(base64.b64encode(data).decode()==s,'base64')
    return data

def native():
    raw=(BASE/'deploy/lab.py').read_bytes().replace(b'\r\n',b'\n')
    need(sha(raw)=='ff447af86bd78a514d3fb69775648906ca771ee48e57f6d703ebd8a5a62d486e','lab.py drift')
    # Only the historical, fixed proxy command. No kind checks or signer from this file.
    env=dict(need=need,re=re,dump=dump)
    exec(compile(raw[raw.index(b'def channel('):raw.index(b'class Lab:')],'lab.py/channel','exec'),env)
    return env['channel']

def utc(s):
    match=re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z',s)
    need(match,'UTC')
    return int(dt.datetime.fromisoformat(match[1]+'+00:00').timestamp())*10**9+int((match[2] or '').ljust(9,'0'))

def rule(data,key,scope):
    need(set(data)=={'payload','signature'},'envelope')
    payload=decode(data['payload'])
    need(len(payload)<=16384,'envelope size')
    key.verify(decode(data['signature']),payload)
    x=load(payload)
    need(set(x)=={'schema','advisory','component','affected','fixed','scope','generation','issuedAt','expiresAt','mode'}
         and x['schema']=='trg31-bg-advisory/v1' and x['advisory']=='CVE-2025-1974' and
         x['component']=='ingress-nginx/controller' and x['affected']=='v1.12.0' and x['fixed']=='v1.12.1'
         and dump(x['scope'])==dump(scope) and type(x['generation']) is int
         and x['generation']==utc(x['issuedAt'])//1000 and utc(x['expiresAt'])==utc(x['issuedAt'])+12*10**9
         and x['mode'] in MODES and (x['mode']!='drain' or scope['drainAllowed'] is True),'rule scope')
    return x

def advance(key,scope,mode,now,new,prior=None):
    cmd=rule(new,key,scope)
    need(cmd['mode']==mode and utc(cmd['issuedAt'])<=now<utc(cmd['expiresAt']),'expired or wrong action')
    if prior is None:
        need(mode=='prepare','not initialized')
    else:
        prev=rule(prior,key,scope)
        need(cmd['generation']>prev['generation'] and MODES.index(mode)>=MODES.index(prev['mode']),'rollback')

def switched(blue,side,ca):
    hooks=copy.deepcopy(blue)
    wh,=hooks
    ref=wh['clientConfig']
    need(wh['name']=='ingresses.bg.trg31.io' and wh['failurePolicy']=='Fail' and
         wh['namespaceSelector']=={'matchLabels':{'kubernetes.io/metadata.name':NS}} and
         ref['service']==dict(name='blue-validation',namespace=NS,port=443,path='/networking/v1/ingresses')
         and 'url' not in ref and side in ('blue','suspend','green'),'validation scope')
    if side=='green':
        need(decode(ca)!=decode(ref['caBundle']),'distinct CA')
        ref['caBundle']=ca
    ref['service']['name']=side+'-validation'
    return hooks

def qualify(directory,authority,action):
    raw=(directory/'approval.json').read_bytes()
    Ed25519PublicKey.from_public_bytes(decode(authority)).verify((directory/'approval.sig').read_bytes(),raw)
    p=load(raw)
    need(p['schema']=='trg.bg.aks/1' and p['run']==p['scope']['run'] and p['scope']['namespace']==NS
         and re.fullmatch('[a-z][a-z0-9-]{1,28}[a-z0-9]',p['run']) and p['context'] and
         p['context']!='default' and p['key']!=authority and action in ACTIONS and action in p['approved']
         and p['issued_ns']<=time.time_ns()<p['until_ns'],'unauthorized or expired')
    for check in ('dedicated_disposable','private_api','no_public_egress','no_cloud_identity','no_host_path_escape',
                  'metadata_blocked','live_policies_qualified','actual_webhook_paths','verified_images',
                  'kyverno_qualified','agent_qualified','independent_probes','clocks_qualified','sole_operator'):
        need(p['checks'][check] is True,'missing qualification '+check)
    for name,pin in [('review.json',p['review_sha256']),('provenance.json',p['scope']['attestationSHA256']),
                     ('isolation.json',p['isolation_sha256'])]:
        need(not (directory/name).is_symlink() and sha((directory/name).read_bytes())==pin,'approval drift')
    need(load((directory/'isolation.json').read_bytes())['historical_approved'] is True,'probe-only scope')
    doc=load((directory/'review.json').read_bytes())
    need(doc['parent']==VERSION and doc['activation']=='NOT_AUTHORIZED_BY_RENDER','renderer')
    refs={}
    for obj in doc['standby']+doc['deferred']:
        m=obj['metadata']
        k=obj['kind'],m.get('namespace',''),m['name']
        need(m['labels'][RUN]==p['run'] and k not in refs and k[1] in (NS,SYS,''),'object')
        refs[k]=obj
    ctl=refs['Deployment',SYS,'controller']['spec']['template']['spec']['containers'][0]
    env={item['name']:item.get('value') for item in ctl['env']}
    need(env['TRG_BG_BACKEND']=='E' and env['TRG_BG_PUBLIC_KEY']==p['key'] and
         env['TRG_BG_RUN']==p['run'],'trust root')
    return p,refs

class Action:
    def __init__(self,dir,authority,action):
        self.p,self.docs=qualify(dir,authority,action)
        self.action=action
        self.authority=Ed25519PublicKey.from_public_bytes(decode(self.p['key']))
        self.scope=self.p['scope']
        need(self.call('get','ns','kube-system','-o','json')['metadata']['uid']==self.p['cluster_uid'],'cluster')
        for ns in (NS,SYS):
            nsobj=self.call('get','ns',ns,'-o','json')['metadata']
            need(nsobj['uid']==self.p['namespaces'][ns] and not nsobj.get('deletionTimestamp')
                 and nsobj['labels'][RUN]==self.p['run'],'namespace')
        nodes=self.call('get','nodes','-o','json')['items']
        need(len(nodes)==2 and len(self.p['nodes'])==2,'node count')
        for node in nodes:
            m=node['metadata']
            info=node['status']['nodeInfo']
            health={q['type']:q['status'] for q in node['status']['conditions']}
            need(self.p['nodes'][m['name']]==[m['uid'],info['bootID']] and
                 m['labels']['trg31.io/disposable']=='true' and info['operatingSystem']=='linux' and
                 info['architecture']=='amd64' and health['Ready']=='True' and not m.get('deletionTimestamp')
                 and all(health[x]=='False' for x in ('DiskPressure','MemoryPressure','PIDPressure')),'worker')
        for component in ('guard','controller'):
            d=self.live('Deployment',component,SYS)
            need(d['status'].get('availableReplicas')==d['spec']['replicas']==1,'system health')
        agent=self.live('DaemonSet','agent',SYS)
        need(agent['status']['numberReady']==agent['status']['desiredNumberScheduled']==2,'agents')
        guard=self.live('ValidatingWebhookConfiguration','trg31-bg-guard','')
        need(guard['webhooks']==self.docs[('ValidatingWebhookConfiguration','','trg31-bg-guard')]['webhooks'],'guard')
    def call(self,*args,body=None):
        need(time.time_ns()<self.p['until_ns'],'approval expired')
        cmd=['kubectl','--context='+self.p['context'],'--request-timeout=5s',*args]
        proc=subprocess.run(cmd,input=body or b'',timeout=9,capture_output=True)
        if proc.returncode:raise ValueError('kubectl refusal sha256 '+sha(proc.stderr))
        return load(proc.stdout)
    def live(self,kind,name,ns=NS):
        obj=self.call('get',kind.lower(),name,'-o','json',*(['-n',ns] if ns else []))
        m=obj['metadata']
        need(obj['kind']==kind and m['name']==name and m.get('namespace','')==ns and
             not m.get('deletionTimestamp') and m['uid']==self.p['uids']['/'.join((kind,ns,name))] and
             m['resourceVersion'],'identity')
        return obj
    def patch(self,obj,path,before,after):
        m=obj['metadata']
        changes=[dict(op='test',path='/metadata/'+k,value=m[k]) for k in ('uid','resourceVersion')]
        changes.extend([dict(op='test',path=path,value=before),dict(op='replace',path=path,value=after)])
        reply=self.call('patch',obj['kind'].lower(),m['name'],'--type=json','-p',dump(changes).decode(),'-o','json',
                        *(['-n',m['namespace']] if 'namespace' in m else []))
        need(reply['metadata']['uid']==m['uid'],'changed UID')
        return reply
    def colors(self):
        for side in ('blue','green'):
            dep=self.live('Deployment',side)
            ata=self.live('ArtifactTrustAssessment',side)
            svc=self.live('Service',side+'-validation')
            container,=dep['spec']['template']['spec']['containers']
            pin=self.docs['Deployment',NS,side]['spec']['template']['spec']['containers'][0]['image']
            need(self.scope[side]==dict(image=pin,deploymentUID=dep['metadata']['uid'],
                  assessmentUID=ata['metadata']['uid'],serviceUID=svc['metadata']['uid']) and
                  container['image']==ata['spec']['artifactRef']==pin and
                  svc['spec']['type']=='ClusterIP' and not svc['spec'].get('externalIPs') and
                  svc['spec']['selector']=={RUN:self.p['run'],SIDE:side} and
                  [(x['port'],x['targetPort']) for x in svc['spec']['ports']]==[(443,8443)],'color binding')
        return self.scope
    def state(self,side,state):
        anchor=self.live('ConfigMap','trg31-anchor-'+side)
        record=load(anchor['data']['record'])
        decision=self.live('ConfigMap','trg31-decision-'+side)['data']
        proof=rule({k.lower():v for k,v in record['Proof'].items()},self.authority,self.scope)
        subject=self.scope[side]
        b=record['Binding']
        need(record['State']==decision['state']==state and str(record['Generation'])==decision['generation'] and
             record['Generation']==proof['generation'] and b['Run']==self.p['run'] and b['Side']==side and
             b['Backend']==decision['backend']=='E' and b['RuleUID']==self.p['uids']['ConfigMap/'+NS+'/trg31-rule'] and
             subject['deploymentUID']==b['WorkloadUID']==decision['workloadUID'] and
             subject['image']==b['Image']==decision['image'] and subject['serviceUID']==b['ServiceUID'] and
             subject['assessmentUID']==b['AssessmentUID']==decision['assessmentUID'] and
             record['Isolation']==decision['isolation'] and decision['operational']=='applied','applied channel')
        ata=self.live('ArtifactTrustAssessment',side)
        condition,=[c for c in ata['status']['conditions'] if c['type']=='TRG31Applied']
        need(ata['metadata']['uid']==subject['assessmentUID'] and ata['status']['trustState']==state
             and condition['status']=='True' and condition['observedGeneration']==ata['metadata']['generation']
             ==ata['status']['observedGeneration'] and
             condition['message']=='generation='+decision['generation']+' operational=applied','assessment')
        if state=='TRUSTED':
            need((side=='green' or proof['mode']=='prepare') and
                 utc(proof['issuedAt'])<=time.time_ns()<utc(proof['expiresAt']),'fresh trust')
        else:
            need(side=='blue' and proof['mode'] in ('drain','full') and
                 record['Isolation'] in ('drain','full'),'withdrawal')
        return record
    def stage(self):
        action=self.action
        if action=='scope':return self.colors()
        if action.startswith('issue-'):
            self.colors()
            mode=action.removeprefix('issue-')
            fresh=load(sys.stdin.buffer.read(65536))['data']
            if 'ConfigMap/'+NS+'/trg31-rule' not in self.p['uids']:
                advance(self.authority,self.scope,mode,time.time_ns(),fresh)
                obj=dict(apiVersion='v1',kind='ConfigMap',metadata=dict(namespace=NS,name='trg31-rule'),data=fresh)
                return self.call('create','--validate=strict','-f','-','-o','json',body=dump(obj))
            old=self.live('ConfigMap','trg31-rule')
            advance(self.authority,self.scope,mode,time.time_ns(),fresh,old['data'])
            return self.patch(old,'/data',old['data'],fresh)
        if action.startswith('start-') or action=='retire-blue':
            side=action.split('-')[1]
            dep=self.live('Deployment',side)
            expected=self.docs['Deployment',NS,side]['spec']
            spec=dep['spec']
            template=spec['template']
            need(spec['selector']==expected['selector'] and template['metadata']['labels'][RUN]==self.p['run'] and
                 template['spec']['nodeSelector']==expected['template']['spec']['nodeSelector'] and
                 template['spec']['containers'][0]['image']==expected['template']['spec']['containers'][0]['image'],
                 'changed deployment')
            if action=='retire-blue':
                need(self.state('blue','REVOKED')['Isolation']=='full' and
                     all(self.p['checks'][k] is True for k in ('preserved_live_probes','verified_backup','end_window')),
                     'withdraw only after evidence')
                return self.patch(dep,'/spec/replicas',1,0)
            if side=='blue':
                cmd=rule(self.live('ConfigMap','trg31-rule')['data'],self.authority,self.scope)
                need(cmd['mode']=='prepare' and utc(cmd['issuedAt'])<=time.time_ns()<utc(cmd['expiresAt']),
                     'advisory already active')
            if side in ('blue','green'):
                self.colors()
                self.state(side,'TRUSTED')
            return self.patch(dep,'/spec/replicas',0,1)
        if action.startswith('route'):
            order=int(action[-1])
            revoked=self.state('blue','REVOKED')
            if order==3: need(revoked['Isolation']=='full','isolation command missing')
            if order==2:
                self.state('green','TRUSTED')
                need(self.p['checks']['green_validation_correlated'] is True and
                     self.p['checks']['selective_protection'] is True,'independent evidence')
                check='trg31-bg-ingress'
                need(self.live('ValidatingWebhookConfiguration',check,'')['webhooks']==switched(
                    self.docs['ValidatingWebhookConfiguration','',check]['webhooks'],'green',self.p['green_ca']),
                    'Green webhook changed')
            dep=self.live('Deployment','proxy')
            def proxy():
                pod,=self.call('get','pod','-n',NS,'-l',SIDE+'=proxy','-o','json')['items']
                m=pod['metadata']
                owner,=m['ownerReferences']
                status,=pod['status']['containerStatuses']
                need(m['uid']==self.p['proxy_uid'] and m['labels'][RUN]==self.p['run'] and
                     not m.get('deletionTimestamp') and owner['kind']=='ReplicaSet' and
                     owner['uid']==self.p['proxy_rs_uid'] and status['ready'] is True and
                     not status['restartCount'] and status['containerID']==self.p['proxy_container_id'] and
                     status['imageID'].split('@')[-1]==dep['spec']['template']['spec']['containers'][0]['image'].split('@')[-1],
                     'proxy incarnation')
                return m['name']
            pod=proxy()
            result=self.call('exec','-n',NS,pod,'-c','app','--',*native()(self.p['run'],order))
            need(proxy()==pod and result['run']==self.p['run'] and result['seq']==order and
                 result['action']==('revoke','switch','retire')[order-1] and
                 result['pool']==('blue' if order==1 else 'green'),'proxy ACK')
            return result
        webhook='trg31-bg-ingress'
        doc=self.docs['ValidatingWebhookConfiguration','',webhook]
        hooks=lambda side:switched(doc['webhooks'],side,self.p['green_ca'])
        if action=='validation':
            self.state('blue','TRUSTED')
            need(hooks('blue')==doc['webhooks'],'validation')
            return self.call('create','--validate=strict','-f','-','-o','json',body=dump(doc))
        live=self.live('ValidatingWebhookConfiguration',webhook,'')
        prev=live['webhooks']
        if action in ('suspend','green-validation'):
            target='suspend' if action=='suspend' else 'green'
            if target=='green':
                self.state('green','TRUSTED')
                need(self.p['checks']['green_tls_and_routes'] is True,'unverified Green')
            need(prev in (hooks('blue'),hooks('suspend')),'one-way transition')
            return self.patch(live,'/webhooks',prev,hooks(target))
        side=action.removeprefix('probe-')
        need(prev==hooks(side),'validator target')
        ing=self.live('Ingress',side)
        result=self.call('annotate','--dry-run=server','--overwrite','-n',NS,'ingress/'+side,
                         'trg31.io/probe='+self.p['run'],'-o','json')
        need(result['metadata']['uid']==ing['metadata']['uid'],'dry run UID')
        return {'dry_run_accepted':True,'validator_attribution':'INCONCLUSIVE_UNTIL_LOG_CORRELATION'}

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('action',choices=sorted(ACTIONS))
    parser.add_argument('directory',type=Path)
    parser.add_argument('--operator-public',required=True)
    opt=parser.parse_args()
    action=Action(opt.directory,opt.operator_public,opt.action)
    print(dump(action.stage()).decode())
