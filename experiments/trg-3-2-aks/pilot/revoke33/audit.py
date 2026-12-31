"""Verify the private archive, identities and Ed25519 receipts; export only TCP/counter evidence."""
import base64, calendar, csv, datetime, hashlib, json
from pathlib import Path
import sys, tarfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import measure
from check_tcp import need,unique

IMAGE='sha256:5651b80be3959a1648f1e88c8f03e110b53082477fbaed2ad401adc10cb82326'
OP='sha256:4f399a574a416b45b7d596506387aeab8fe1b0d20f5dce4628591bb0b04c810c'
ELF='abfe0b7aee64615a2690bf2594a6d01154a73f0bfece7e07e722d4e0f72cd95c'
ROLES=('controller','agent','inspect','target','client','witness')

def compact(x):
    return json.dumps(x,separators=(',',':'))

def load(raw):
    return json.loads(raw,object_pairs_hook=unique)

def sha(s):
    return hashlib.sha256(s if isinstance(s,bytes) else s.encode()).hexdigest()

def utc(s):
    need(s.endswith('Z'),'UTC')
    h,_,ns=s[:-1].partition('.')
    need(len(ns)<=9,'precision')
    return calendar.timegm(datetime.datetime.fromisoformat(h).timetuple())*10**9+int(ns.ljust(9,'0'))

def b64(s):
    return base64.b64decode(s,validate=True)

def only(rows,k):
    x,=[r for r in rows if r.get('k')==k]
    return x

def verify_archive(p):
    with tarfile.open(p/'log.tar') as tf:
        names=set()
        for ent in tf.getmembers():
            if ent.isdir():
                continue
            f=Path(ent.name).name
            need(ent.isfile() and f not in names and ent.name in (f,'./'+f),'archive member')
            need(tf.extractfile(ent).read()==(p/f).read_bytes(),'archive mismatch')
            names.add(f)
    need({'context.json','code','trg31-controls.json','trg31-system.json'} |
         {r+'.'+s for r in ROLES for s in ('json','log')} <= names,'archive inputs')
    need((p/'code').read_text().strip()=='0','run status')
    return names

def verify_links(agent,obs):
    attach=[x for x in agent if x.get('k')=='attach']
    closed=[x for x in agent if x.get('k')=='close']
    base,on,off=[only(obs,k) for k in ('baseline','attached','detached')]
    need([x['k'] for x in obs]==['start','baseline','attached','detached'],'query order')
    need([x['hook'] for x in attach]==['trg31_ingress','trg31_egress'] and
         len({x['parent'] for x in attach+[base,on,off]})==len({x['child'] for x in attach+[base,on,off]})==1 and
         base['parent']!=base['child'] and
         len({x['link'] for x in attach})==len({x['program'] for x in attach})==2 and
         [x['link'] for x in attach]==[x['link'] for x in closed],'attachment identities')
    need(base['hi']<attach[0]['ns']<attach[1]['ns']<on['hi']<only(agent,'end')['ns']<closed[0]['ns']<off['lo'] and
         off['empty_after']==3 and off['sample']>on['sample']>base['sample']==0,'attachment times')
    for i,x in enumerate(attach):
        for stage in (base,on,off):
            h=stage['hooks'][i]
            need(h['hook']==x['hook'] and h['program']==(x['program'] if stage is on else 0) and
                 h['link'] in (0,x['link'] if stage is on else 0),'observer mismatch')
    return dict(attached=attach,observer=[base,on,off],close=closed)

def signed_application(agent,acts,scope,uid,run):
    pub=b64(only(agent,'report_key')['public'])
    key=Ed25519PublicKey.from_public_bytes(pub)
    idx=0
    prev='0'*64
    link=next(x for x in agent if x.get('k')=='attach')
    for r in agent:
        if 'schema' not in r:
            continue
        a=acts[idx]
        idx+=1
        data=b64(r['payload'])
        key.verify(b64(r['signature']),data)
        y=load(data)
        need(r['key_id']==sha(pub)==y['key_id'] and r['schema']==y['schema']=='trg32-agent/v1' and
             y['session']==uid and y['run']==run and y['scope_sha256']==scope and
             y['index']==idx and y['prev_sha256']==prev and all(y[k]==a[k] for k in ('lo','hi','grant','g','record_sha256')) and
             y['parent']==link['parent'] and y['child']==link['child'],'signed application')
        prev=sha(compact(r))
    need(idx==2,'missing reports')
    return idx

def audit(p):
    def obj(f):
        return load((p/f).read_bytes())
    def rows(f):
        return [load(x) for x in (p/f).read_bytes().splitlines() if x.startswith(b'{')]
    names=verify_archive(p)
    c=obj('context.json')
    run=c['run']
    full=c['family']=='integrated'
    need(p.name==run and c['image'].endswith('@'+IMAGE) and c['controller'].endswith('@'+OP),'scope or digest')
    inv=obj('trg31-system.json')+obj('trg31-controls.json')
    need(len(inv)==len({o['uid'] for o in inv}),'unique inventory')
    ref={(o['kind'],o['name'],o['ns']):o['uid'] for o in inv}
    need(ref['ConfigMap',run,'trg31-system']==c['journal'],'journal')
    if full:
        need({'ata.json','channel.json'}<=names and ref['ArtifactTrustAssessment',run,'trg31-controls']==c['assess'] and
             ref['Deployment',run,'trg31-controls']==c['work_uid'],'deployment')
    else:
        need(ref['ServiceAccount',run+'-controller','trg31-system']==c['assess'],'principal')
    for role in ROLES:
        item=obj(role+'.json')
        ct,=item['containers']
        ns='trg31-system' if role in ROLES[:3] else 'trg31-controls'
        expected=OP if full and role=='controller' else IMAGE
        real=full and role=='target'
        need(item['node']==c['node'] and (real or ref['Pod',run+'-'+role,ns]==item['uid']) and
             item['ns']==ns and ct['restartCount']==0 and ct['imageID'].split('@')[-1]==expected,role+' runtime')
        if real:
            need(item['phase']=='Running' and 'running' in ct['state'] and item['uid'] in ref.values(),'live target')
        else:
            need(ct['state']['terminated']['exitCode']==0 and item['phase']=='Succeeded',role+' exit')
    t=obj('target.json')
    cid=t['containers'][0]['containerID']
    need(cid.startswith('containerd://') and len(cid.split('//')[1])==64,'runtime id')
    ctrl,agent,obs=map(rows,('controller.log','agent.log','inspect.log'))
    for log in (ctrl,agent,obs):
        timed=[x for x in log if 'k' in x]
        need(all(x.get('run',run)==run for x in timed) and all(x['ns']<=y['ns'] for x,y in zip(timed,timed[1:])), 'ordering')
    links=verify_links(agent,obs)
    keys=only(ctrl,'keys')
    pub=Ed25519PublicKey.from_public_bytes(b64(keys['public']))
    source=Ed25519PublicKey.from_public_bytes(b64(keys['source']))
    need(keys['source']!=keys['public'],'separate keys')
    scope=sha("TRG32/scope/v1\n"+compact(dict(ClusterUID=c['cluster'],NamespaceUID=c['nsuid'],
        Namespace='trg31-controls',Workload=run,Image=c['image'],Backend='C',JournalNamespace='trg31-system',
        JournalName=run,JournalUID=c['journal'],PublicKeyB64=keys['public'],SourceKeyB64=keys['source'])))
    if full:
        ready=only(ctrl,'ready')
        spec=ready['spec_hash']
        work=c['work_uid']
        need(work==ready['work_uid'] and c['assess']==ready['assess_uid'],'initial bindings')
    else:
        spec=sha(compact([run,t['uid'],cid.split('//')[1],c['node'],c['boot'],c['plan']]))
        work=t['uid']
    ds=[r for r in ctrl if r.get('k')=='decision']
    acts=[r for r in agent if r.get('k')=='activation']
    need(len(ds)>=2 and [r['g'] for r in ds]==list(range(1,len(ds)+1)) and
         [r['g'] for r in acts]==[len(ds)-1,len(ds)] and len(set(d['rv'] for d in ds))==len(ds),'generation')
    offsets=[]
    for d in ds:
        g=d['g']
        rec=load(d['record'])
        state,action=('REVOKED','quarantine') if g==len(ds) else ('TRUSTED','')
        pub.verify(b64(d['signature']),('TRG32/decision/v1\n'+scope+'\n'+d['record']).encode())
        source.verify(b64(d['source_signature']),d['stimulus'].encode())
        need(d['scope_sha256']==scope and rec['KeyPin']==sha(compact(keys['source'])) and rec['Digest']==sha(d['stimulus']),'stimulus')
        if full:
            intent='grant' if g==1 else ('revoke' if g==len(ds) else 'renew')
            need(load(d['stimulus'])==dict(subject=c['image'],status=state.lower(),issued_at=rec['Issued'],version=g,
              reason=':'.join(['TRG32/v1',scope,c['assess'],work,intent])) and d['signal_ns']<=d['t0_ns'],'source intent')
        else:
            need(load(d['stimulus'])==['TRG32/lab/v1',scope,spec,g,state,rec['Issued']],'stimulus scope')
        need(rec['Binding']==dict(Backend='C',AssessmentUID=c['assess'],WorkloadUID=work,Image=c['image'],SpecHash=spec)
             and rec['Generation']==rec['Version']==g and rec['State']==state and rec['Action']==action,'decision')
        need(d['t0_ns']<=d['t0_hi_ns']<=d['put_begin_ns']<=d['put_ack_ns'] and
             utc(rec['Issued'])<=utc(rec['Decided']) and
             0<utc(rec['Expires'])-utc(rec['Decided'])<=12*10**9,'lease')
        offsets.extend(utc(rec['Decided'])-d[k] for k in ('t0_ns','t0_hi_ns'))
    for d,a in zip(ds[-2:],acts):
        need(d['put_begin_ns']<=a['t1']<=a['lo']<=a['hi']<=a['ns'] and
             a['begin']<=a['t1'],'application times')
        if full:
            need(a['record_sha256']==sha(d['record']) and all(x['ok'] for x in a['gets']) and
                 [x['step'] for x in a['gets']]==['journal','ata','decision','anchor','decision_again','anchor_again','journal_again'],'complete reads')
        else:
            need(a['rv']==d['rv'],'journal version')
    need(max(offsets)-min(offsets)<=5_000_000,'time drift')
    auth,deny=acts
    need(auth['deadline']>deny['boot_ns'],'no expiry before withdrawal')
    op={}
    if full:
        op['reports_verified']=signed_application(agent,acts,scope,t['uid'],run)
        status=obj('ata.json')
        need(status['uid']==c['assess'] and status['status']['trustState']=='REVOKED' and
            any(x['type']=='TRG31Applied' and x['status']=='True' and x['message']==f'generation={len(ds)} operational=applied' for x in status['status']['conditions']),'ATA final')
        docs={o['name']:o for o in obj('channel.json')}
        for o in docs.values():
            need(o['labels']['trg31.io/target']==run and o['labels']['trg31.io/assessment']==c['assess'] and o['labels']['trg31.io/workload']==work,'owner')
        ch=docs['trg31-decision-'+run]['data']
        np=docs['trustgap-quarantine-'+run]['spec']
        need(np['podSelector']=={'matchLabels':{'trg31.io/target':run}} and set(np['policyTypes'])=={'Egress','Ingress'}
             and not np.get('ingress') and not np.get('egress'),'policy')
        need(ch['state']=='REVOKED' and ch['operational']=='applied' and int(ch['generation'])==len(ds) and
             docs['trg31-anchor-'+run]['data']=={'record':ds[-1]['record']},'channel')
        op.update(final_channel='REVOKED/applied',signal_ns=ds[-1]['signal_ns'],policy='ingress+egress',closed_early=any(x.get('k')=='unavailable' for x in agent))
    plan=only(agent,'plan')
    need(plan['at']==only(ctrl,'plan')['at'] and plan['mode']==c['mode'] and
         plan['object']==ELF and plan['scope']==scope,'arm')
    r=dict(run=run,mode=c['mode'],family=c['family'],date=load(ds[-1]['record'])['Decided'],image=IMAGE,
        elf=ELF,raw_sha256=sha((p/'log.tar').read_bytes()),T0_ns=ds[-1]['t0_ns'],T0_hi_ns=ds[-1]['t0_hi_ns'],
        put_begin_ns=ds[-1]['put_begin_ns'],put_ack_ns=ds[-1]['put_ack_ns'],activation=deny,
        signatures_verified=len(ds),links=links,phase_ms=int(c['phase']),lead_ms=int(c['lead']),
        counts=[x for x in agent if x.get('k') in ('counts','end')],offset_range_ns=max(offsets)-min(offsets),**op)
    r['activation']={k:v for k,v in deny.items() if k!='rv'}
    r['tcp']={role:rows(role+'.log') for role in ROLES[3:]}
    original=measure.verify(r)
    ports={}
    for stream in r['tcp'].values():
        for row in stream:
            if 'p' in row:
                row['p']=ports.setdefault(row['p'],len(ports)+1)
    need(original==measure.verify(r),'public mismatch')
    return r,original

if __name__=='__main__':
    for name in sys.argv[1:]:
        p=Path(name)
        verdict,report=audit(p)
        print(p.name,report['verdict'],report['anomalies'],verdict['signatures_verified'],report['T2_hi_ms'],report['fast_stable_start_ms'])
        raw=compact(verdict)+'\n'
        out=p/'check.json'
        if out.exists():
            need(out.read_text()==raw,'check changed')
        else:
            out.write_bytes(raw.encode())
