"""Verify the sealed private inputs before exporting the minimal public record."""
import base64
import calendar
import datetime
import hashlib
import json
from pathlib import Path
import sys
import tarfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0,str(Path(__file__).resolve().parent))
import check_tcp as tcp

need = tcp.need
IMAGE='sha256:b617e274c0cf935f13edabcd3112d9017e0287cb97e00038b619eaddfc36df69'
ELF='abfe0b7aee64615a2690bf2594a6d01154a73f0bfece7e07e722d4e0f72cd95c'

def sha(s):
    return hashlib.sha256(s if isinstance(s,bytes) else s.encode()).hexdigest()

def compact(x):
    return json.dumps(x,separators=(',',':'))

def load(raw):
    return json.loads(raw,object_pairs_hook=tcp.unique)

def utc(s):
    need(s.endswith('Z'),'UTC')
    h,_,ns=s[:-1].partition('.')
    need(len(ns)<=9,'precision')
    return calendar.timegm(datetime.datetime.fromisoformat(h).timetuple())*10**9+int(ns.ljust(9,'0'))

def b64(s):
    return base64.b64decode(s,validate=True)

def audit(p):
    def obj(f):
        return load((p/f).read_bytes())
    def rows(f):
        return list(map(load,(p/f).read_bytes().splitlines()))
    def only(log,k):
        x,=[r for r in log if r['k']==k]
        return x
    with tarfile.open(p/'log.tar') as tf:
        names=set()
        for ent in tf.getmembers():
            if ent.isdir():
                continue
            f=Path(ent.name).name
            need(ent.isfile() and f not in names and ent.name in (f,'./'+f),'archive')
            need(tf.extractfile(ent).read()==(p/f).read_bytes(),'archive mismatch')
            names.add(f)
    roles=('agent','controller','target','client','witness')
    need({'context.json','code','trg31-controls.json','trg31-system.json'} |
         {r+'.'+s for r in roles for s in ('json','log')} <= names,'archive inputs')
    need((p/'code').read_text().strip()=='0','run status')
    c=obj('context.json')
    run=c['run']
    need(p.name==run and c['image'].endswith('@'+IMAGE),'scope or digest')
    inv=obj('trg31-system.json')+obj('trg31-controls.json')
    need(len(inv)==len({o['uid'] for o in inv})==12,'inventory')
    ref={(o['kind'],o['name'],o['ns']):o['uid'] for o in inv}
    need(ref['ConfigMap',run,'trg31-system']==c['journal'] and
         ref['ServiceAccount',run+'-controller','trg31-system']==c['assess'],'journal or principal')
    for role in roles:
        item=obj(role+'.json')
        ct,=item['containers']
        ns='trg31-system' if role in roles[:2] else 'trg31-controls'
        need(item['node']==c['node'] and ref['Pod',run+'-'+role,ns]==item['uid'] and
             item['ns']==ns and ct['restartCount']==0 and ct['state']['terminated']['exitCode']==0 and
             item['phase']=='Succeeded' and ct['imageID'].split('@')[-1]==IMAGE,role+' runtime')
    t=obj('target.json')
    cid=t['containers'][0]['containerID']
    need(cid.startswith('containerd://') and len(cid.split('//')[1])==64,'runtime id')
    ctrl,agent=rows('controller.log'),rows('agent.log')
    for log in (ctrl,agent):
        need(all(x['run']==run for x in log) and all(x['ns']<=y['ns'] for x,y in zip(log,log[1:])), 'ordering')
    keys=only(ctrl,'keys')
    pub=Ed25519PublicKey.from_public_bytes(b64(keys['public']))
    source=Ed25519PublicKey.from_public_bytes(b64(keys['source']))
    need(keys['source']!=keys['public'],'separate keys')
    scope=sha("TRG32/scope/v1\n"+compact(dict(ClusterUID=c['cluster'],NamespaceUID=c['nsuid'],
        Namespace='trg31-controls',Workload=run,Image=c['image'],Backend='C',JournalNamespace='trg31-system',
        JournalName=run,JournalUID=c['journal'],PublicKeyB64=keys['public'],SourceKeyB64=keys['source'])))
    spec=sha(compact([run,t['uid'],cid.split('//')[1],c['node'],c['boot'],c['plan']]))
    ds=[r for r in ctrl if r['k']=='decision']
    acts=[r for r in agent if r['k']=='activation']
    need([r['g'] for r in ds]==[r['g'] for r in acts]==[1,2] and ds[0]['rv']!=ds[1]['rv'],'two transitions')
    offsets=[]
    for d,a in zip(ds,acts):
        g=d['g']
        rec=load(d['record'])
        state,action=('TRUSTED','') if g==1 else ('REVOKED','quarantine')
        pub.verify(b64(d['signature']),('TRG32/decision/v1\n'+scope+'\n'+d['record']).encode())
        source.verify(b64(d['source_signature']),d['stimulus'].encode())
        need(d['scope_sha256']==scope and rec['KeyPin']==sha(compact(keys['source'])) and
             rec['Digest']==sha(d['stimulus']) and
             load(d['stimulus'])==['TRG32/lab/v1',scope,spec,g,state,rec['Issued']],'stimulus')
        need(rec['Binding']==dict(Backend='C',AssessmentUID=c['assess'],WorkloadUID=t['uid'],Image=c['image'],SpecHash=spec)
             and rec['Generation']==rec['Version']==g and rec['State']==state and rec['Action']==action,'decision')
        need(d['t0_ns']<=d['t0_hi_ns']<=d['put_begin_ns']<=d['put_ack_ns'] and
             d['put_begin_ns']<=a['t1']<=a['lo']<=a['hi']<=a['ns'] and
             a['rv']==d['rv'] and a['begin']<=a['t1'],'application')
        need(utc(rec['Issued'])<=utc(rec['Decided']) and
             a['hi']-d['t0_ns']<utc(rec['Expires'])-utc(rec['Decided'])<=12*10**9,'lease')
        offsets.extend(utc(rec['Decided'])-d[k] for k in ('t0_ns','t0_hi_ns'))
    need(max(offsets)-min(offsets)<=5_000_000,'time drift')
    auth,deny=acts
    need(auth['deadline']>deny['boot_ns'],'no expiry before withdrawal')
    links=[x for x in agent if x['k']=='attach']
    closed=[x for x in agent if x['k']=='close']
    need([x['hook'] for x in links]==['trg31_ingress','trg31_egress'] and
         len({x['parent'] for x in links})==len({x['child'] for x in links})==1 and
         len({x['link'] for x in links})==len({x['program'] for x in links})==2 and
         [x['link'] for x in links]==[x['link'] for x in closed] and
         links[-1]['ns']<auth['lo']<deny['hi']<closed[0]['ns'],'attachments')
    plan=only(agent,'plan')
    need(plan['at']==only(ctrl,'plan')['at'] and plan['mode']==c['mode'] and
         plan['object']==ELF and plan['scope']==scope,'arm')
    tcpcheck=tcp.verify(p,ds[1]['t0_ns'],deny['hi'])
    need(tcpcheck['run']==run and tcpcheck['at_ns']==plan['at'],'probe scope')
    verdict=dict(run=run,mode=c['mode'],date=load(ds[1]['record'])['Decided'],image=IMAGE,
        elf=ELF,raw_sha256=sha((p/'log.tar').read_bytes()),T0_ns=ds[1]['t0_ns'],T0_hi_ns=ds[1]['t0_hi_ns'],
        put_begin_ns=ds[1]['put_begin_ns'],put_ack_ns=ds[1]['put_ack_ns'],activation=deny,
        signatures_verified=len(ds),close_absent=[x['absent'] for x in closed],
        counts=[x for x in agent if x['k'] in ('counts','end')],offset_range_ns=max(offsets)-min(offsets))
    verdict['activation']={k:v for k,v in deny.items() if k!='rv'}
    return verdict,tcpcheck

if __name__=='__main__':
    for name in sys.argv[1:]:
        p=Path(name)
        verdict,report=audit(p)
        print(p.name,report['verdict'],report['anomalies'],verdict['signatures_verified'],verdict['offset_range_ns'])
        raw=compact(verdict)+'\n'
        out=p/'check.json'
        if out.exists():
            need(out.read_text()==raw,'check changed')
        else:
            out.write_bytes(raw.encode())
