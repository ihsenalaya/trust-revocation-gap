"""Private regrant38 archive verification. stdout carries no Kubernetes identifiers."""
import argparse
import json
from pathlib import Path
import re
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'revoke36'))
from audit36 import audit, replay36, only, b64, need, load
from audit import compact, sha, utc


def inventory(p, inv, node, image, operator):
    names = audit.verify_archive(p)
    need({'ata.json','channel.json'} <= names, 'missing integrated evidence')
    read = lambda k: load((p/(k+'.json')).read_bytes())
    c = read('context')
    run = c['run']
    i = 'AB'.index(node)
    need(node in ('A','B') and p.name == run and
         re.fullmatch('trg32-rx-'+node.lower()+'38[123][a-z]', run), 'run or node')
    need(c['family']=='integrated' and c['mode']=='watch' and
         int(c['phase'])==0 and int(c['lead'])==0, 'conditions')
    need(len(set(inv['nodes']))==len(set(inv['boots']))==2 and
         c['cluster']==inv['cluster_uid'] and c['nsuid']==inv['controls_uid'] and
         c['node']==inv['nodes'][i] and c['boot']==inv['boots'][i], 'inventory')
    for digest, field in ((image,'image'),(operator,'controller')):
        need(re.fullmatch(r'sha256:[a-f0-9]{64}',digest) and c[field].endswith('@'+digest),
             'image pin')
    need(image!=operator, 'image role collision')
    inventory = read('trg31-system')+read('trg31-controls')
    refs = {(o['kind'],o['name'],o['ns']):o['uid'] for o in inventory}
    need(len(refs)==len(inventory)==len(set(refs.values())) and all(refs.values()),
         'duplicate or empty UID')
    ns='trg31-controls'
    need(refs['ConfigMap',run,'trg31-system']==c['journal'] and
         refs['ArtifactTrustAssessment',run,ns]==c['assess'] and
         refs['Deployment',run,ns]==c['work_uid'], 'scope bindings')
    unique_ids, pods = set(),set()
    for role in audit.ROLES:
        obj = read(role)
        ct, = obj['containers']
        space = 'trg31-system' if role in audit.ROLES[:3] else ns
        digest = operator if role=='controller' else image
        cid = ct['containerID']
        need(obj['node']==c['node'] and obj['ns']==space and ct['restartCount']==0 and
             ct['imageID'].split('@')[-1]==digest and re.fullmatch('containerd://[a-f0-9]{64}',cid)
             and cid not in unique_ids and obj['uid'] not in pods,'runtime binding')
        unique_ids.add(cid)
        pods.add(obj['uid'])
        if role=='target':
            need(obj['phase']=='Running' and 'running' in ct['state'] and
                 any(k=='Pod' and n.startswith(run+'-') and nspace==ns and uid==obj['uid']
                     for (k,n,nspace),uid in refs.items()), 'target not live')
        else:
            need(refs['Pod',run+'-'+role,space]==obj['uid'] and obj['phase']=='Succeeded'
                 and ct['state']['terminated']['exitCode']==0, 'pod failure or mismatch')
    return c, read('target')['uid'], read('ata'), read('channel')


def controller(rows,c):
    keys = only(rows,'keys')
    ready = only(rows,'ready')
    run, work, ata = c['run'], c['work_uid'],c['assess']
    need(ready['work_uid']==work and ready['assess_uid']==ata, 'initial binding')
    pub = Ed25519PublicKey.from_public_bytes(b64(keys['public']))
    source = Ed25519PublicKey.from_public_bytes(b64(keys['source']))
    need(keys['source']!=keys['public'], 'independent keys')
    scope=sha("TRG32/scope/v1\n"+compact(dict(ClusterUID=c['cluster'],NamespaceUID=c['nsuid'],
        Namespace='trg31-controls',Workload=run,Image=c['image'],Backend='C',JournalNamespace='trg31-system',
        JournalName=run,JournalUID=c['journal'],PublicKeyB64=keys['public'],SourceKeyB64=keys['source'])))
    ds=[r for r in rows if r.get('k')=='decision']
    commits=[r for r in rows if r.get('event')=='trg32_journal_commit']
    n=len(ds)
    need(n>=4 and len(commits)==n and [d['g'] for d in ds]==list(range(1,n+1))
         and len({d['rv'] for d in ds})==n, 'journal length or sequence')
    offsets=[]
    for i,(d,j) in enumerate(zip(ds,commits)):
        g=i+1
        rec=load(d['record'])
        state,action=('REVOKED','quarantine') if g==n-1 else ('TRUSTED','')
        intent='grant' if g in (1,n) else ('revoke' if g==n-1 else 'renew')
        pub.verify(b64(d['signature']),('TRG32/decision/v1\n'+scope+'\n'+d['record']).encode())
        source.verify(b64(d['source_signature']),d['stimulus'].encode())
        need(d['scope_sha256']==scope and rec['KeyPin']==sha(compact(keys['source']))
             and rec['Digest']==sha(d['stimulus']),'stimulus')
        need(load(d['stimulus'])==dict(subject=c['image'],status=state.lower(),issued_at=rec['Issued'],
            version=g,reason=':'.join(['TRG32/v1',scope,ata,work,intent])), 'source intent')
        need(rec['Binding']==dict(Backend='C',AssessmentUID=ata,WorkloadUID=work,Image=c['image'],
             SpecHash=ready['spec_hash']) and rec['Generation']==rec['Version']==g
             and rec['State']==state and rec['Action']==action, 'signed decision')
        need(j['scope_sha256']==scope and j['generation']==g and j['uid']==c['journal'] and
             j['record_sha256']==sha(d['record']) and j['rv']==d['rv'] and j['rv'] and
             j['data']=={'record':d['record'],'signature':d['signature']} and j['previous_rv']
             and j['previous_rv']!=j['rv'] and (not i or j['previous_rv']==ds[i-1]['rv']),
             'journal lineage')
        need(d['signal_ns']<=d['t0_ns']<=d['t0_hi_ns']<=j['pre'][0]<=j['pre'][2]
             <=d['put_begin_ns']<=d['put_ack_ns']<=j['post'][0]<=j['post'][2]<=d['ns']
             and (not i or ds[i-1]['ns']<d['signal_ns']) and utc(rec['Issued'])<=utc(rec['Decided'])
             and 0<utc(rec['Expires'])-utc(rec['Decided'])<=12*10**9, 'publication or lease timing')
        offsets.extend(utc(rec['Decided'])-d[k] for k in ('t0_ns','t0_hi_ns'))
        for point in (j['pre'],j['post']):
            offsets.extend((point[1]-point[0],point[1]-point[2]))
    drift=max(offsets)-min(offsets)
    need(drift<=5_000_000, 'clock drift')
    plan=only(rows,'plan')
    need(plan['at']+3_125_000_000==plan['scheduled_ns'] and
         plan['regrant_ns']==plan['scheduled_ns']+2_100_000_000 and
         [plan[k] for k in ('grant_g','revoke_g','regrant_g')]==[n-2,n-1,n] and
         plan['ns']<plan['at'] and plan['scheduled_ns']<=ds[-2]['signal_ns'] and
         ds[-2]['ns']<plan['regrant_ns']<=ds[-1]['signal_ns'], 'schedule')
    policies=[only(rows,'policy_'+key) for key in ('created','delete','absent')]
    first,remove,absent=policies
    need(first['uid'] and first['rv'] and all(z['uid']==first['uid'] and z['rv']==first['rv']
         and z['run']==run and z['workload_uid']==work and z['assessment_uid']==ata
         and z['pre_ns']<=z['post_ns']<=z['ns'] for z in policies), 'policy identity')
    need(ds[-2]['put_ack_ns']<=first['pre_ns'] and first['ns']<=ds[-2]['ns'] and
         ds[-1]['put_ack_ns']<=remove['pre_ns'] and remove['ns']<=absent['pre_ns'] and
         absent['ns']<=ds[-1]['ns'], 'policy sequence')
    return scope,ds,drift,plan,policies

def reports(agent,acts,target,scope,run):
    # Same envelope chain as audit.signed_application, now with three receipts.
    public=b64(only(agent,'report_key')['public'])
    key=Ed25519PublicKey.from_public_bytes(public)
    records=[x for x in agent if 'schema' in x]
    need(len(records)==len(acts)==3,'application report count')
    link=next(x for x in agent if x.get('k')=='attach')
    prev='0'*64
    for i,(r,a) in enumerate(zip(records,acts),1):
        data=b64(r['payload'])
        key.verify(b64(r['signature']),data)
        y=load(data)
        need(r['key_id']==sha(public)==y['key_id'] and r['schema']==y['schema']=='trg32-agent/v1'
             and y['session']==target and y['run']==run and y['scope_sha256']==scope
             and y['index']==i and y['prev_sha256']==prev and all(y[k]==a[k] for k in ('lo','hi','grant','g','record_sha256'))
             and y['parent']==link['parent'] and y['child']==link['child']
             and agent.index(a)<agent.index(r)<agent.index(acts[i] if i<3 else only(agent,'end')),
             'signed application')
        prev=sha(compact(r))
    guards=[x for x in agent if x.get('k')=='guard35']
    auth,deny,release=acts
    if not guards:
        need(any(x.get('k')=='unavailable' and auth['ns']<x['ns']<deny['lo'] for x in agent),
             'missing conservative guard')
        return None
    event,=guards
    data=b64(event['body'])
    key.verify(b64(event['sig']),b'TRG32/guard35/v1|'+data)
    g=load(data)
    need(g['run']==event['run']==run and g['scope']==scope and g['old_g']==auth['g']
         and g['g']==deny['g'] and g['record_sha256']==deny['record_sha256']
         and g['grant']==g['pending']==0 and g['lo']<=g['hi']<=g['ns']<=event['ns']<=deny['lo']
         and g['pod']==target and g['parent']==link['parent'] and g['child']==link['child']
         and auth['boot_ns']<g['boot_ns']<deny['boot_ns']<auth['deadline']==g['deadline'],
         'signed guard scope, time, grant or generation')
    return g


def state(ata,docs,c,d):
    run=c['run']
    rec=load(d['record'])
    need(ata['uid']==c['assess'] and ata['spec']['artifactRef']==c['image']
         and ata['status']['trustState']=='TRUSTED', 'final assessment')
    cond,=[x for x in ata['status']['conditions'] if x['type']=='TRG31Applied']
    need(cond['status']=='True' and cond['message']==f"generation={d['g']} operational=applied",
         'final ATA operation')
    for o in docs:
        need(o['kind']=='ConfigMap' and o['ns']=='trg31-controls' and
             o['labels']['trg31.io/target']==run and o['labels']['trg31.io/assessment']==c['assess']
             and o['labels']['trg31.io/workload']==c['work_uid'], 'channel ownership')
    data={o['name']:o['data'] for o in docs}
    need(len(docs)==len(data)==2 and len({o['uid'] for o in docs})==2 and
         data['trg31-anchor-'+run]=={'record':d['record']},'policy absent and anchor current')
    ch=data['trg31-decision-'+run]
    need(ch['state']=='TRUSTED' and ch['operational']=='applied' and ch['generation']==str(d['g'])
         and ch['decidedAt']==rec['Decided'] and ch['expiresAt']==rec['Expires'] and
         ch['workloadUID']==c['work_uid'] and ch['assessmentUID']==c['assess'] and
         ch['backend']=='C' and ch['image']==c['image'], 'final channel')


def verify(p,node,inv,image,operator):
    c,target,ata,docs=inventory(p,inv,node,image,operator)
    run=c['run']
    def logs(name):
        return [load(x) for x in (p/(name+'.log')).read_bytes().splitlines() if x.startswith(b'{')]
    ctrl,agent,obs=map(logs,['controller','agent','inspect'])
    for stream in (ctrl,agent,obs):
        timed=[x for x in stream if 'k' in x]
        need(all(x.get('run',run)==run and type(x['ns']) is int for x in timed)
             and all(x['ns']<=y['ns'] for x,y in zip(timed,timed[1:])), 'clock or run ordering')
    links=audit.verify_links(agent,obs)
    scope,ds,drift,plan,policies=controller(ctrl,c)
    config=only(agent,'plan')
    need(config['at']==plan['at'] and config['scope']==scope and config['object']==audit.ELF
         and config['mode']==c['mode'], 'agent plan')
    need(only(agent,'report_key')['public'] not in only(ctrl,'keys').values(), 'report key separation')
    acts=[x for x in agent if x.get('k')=='activation']
    need([a['g'] for a in acts]==list(range(len(ds)-2,len(ds)+1)) and
         [a['grant'] for a in acts]==[1,0,1] and [a['state'] for a in acts]==['TRUSTED','REVOKED','TRUSTED'],
         'activation generations or grants')
    auth,deny,release=acts
    proof=reports(agent,acts,target,scope,run)
    durations=[]
    for d,a in zip(ds[-3:],acts):
        need(d['put_begin_ns']<=a['t1']<=a['lo']<=a['hi']<=a['ns'] and a['begin']<=a['t1']
             and a['readback'] is True and a['record_sha256']==sha(d['record']), 'readback or timing')
        if a['grant']:
            need(a['op']=='applied' and a['deadline']>a['boot_ns'], 'grant not ready or expired')
        timing,_=replay36.timing(dict(run=run,activation=a,T0_ns=d['t0_ns']),
                                  'serial' if a is auth or (a is release and run[-2]=='1') else 'parallel')
        durations.append(dict(g=a['g'],grant=a['grant'],operation=a['op'],
             decision_to_map_lo_ns=a['lo']-d['t0_hi_ns'],decision_to_map_hi_ns=a['hi']-d['t0_ns'],
             signal_to_decision_ns=d['t0_ns']-d['signal_ns'],decision_to_ack_ns=d['put_ack_ns']-d['t0_ns'],
             ack_to_cycle_ns=a['begin']-d['put_ack_ns'],read_ns=a['t1']-a['begin'],
             read_end_to_map_ns=a['hi']-a['t1'],get_count=timing['n_get'],peak_get=timing['peak_get'],watch_triggered=bool(a['hint'])))
    end=only(agent,'end')
    need(auth['hi']<plan['at']<ds[-2]['signal_ns']<deny['hi']<ds[-1]['signal_ns']<release['hi']<end['ns']
         and auth['deadline']>deny['boot_ns'] and end['generation']==release['g'] and end['grant']==1,
         'traffic/lease sequence')
    state(ata,docs,c,ds[-1])
    early=[x for x in agent if x.get('k')=='unavailable']
    if proof:
        g=dict(proof,signed_verified=True)
        if 'journal' not in g and early:
            g['journal']=early[0]['gets'][0]
        r=dict(activation=deny,run=run,T0_ns=ds[-2]['t0_ns'],put_begin_ns=ds[-2]['put_begin_ns'],
               guard=g,closed_early=bool(early),counts=[dict(counts=release['before'])])
        replay36.guard_fields(r)
        replay36.lookups(r,'concurrent')
    # A missing signed early guard may never be used to claim earlier attribution.
    upper=proof['hi'] if proof else deny['hi']
    need(upper>=ds[-2]['put_begin_ns'] and upper<=deny['hi'],'deny bound')
    rechecks=[x for x in agent if x.get('k')=='retry38']
    for z in rechecks:
        need(deny['ns']<z['ns']<release['lo'] and 1<=z['attempt']<=8,'retry outside denial')
    return dict(schema='trg.regrant38/authority-v1',run=run,worker=node,
        raw_sha256=sha((p/'log.tar').read_bytes()),agent_image=image,controller_image=operator,elf=audit.ELF,
        offset_range_ns=drift,decisions_verified=len(ds),reports_verified=3,
        guard_verified=bool(proof),unavailable_n=len(early),retry38_n=len(rechecks),retry_gets=sum(len(z['gets']) for z in rechecks),
        guard_boundary='signed_guard' if proof else 'final_denial_only',final_channel='TRUSTED/applied',
        at_ns=plan['at'],revoke_ns=ds[-2]['t0_ns'],deny_hi_ns=upper,revoke_final_hi_ns=deny['hi'],
        grant_ns=ds[-1]['t0_ns'],allow_lo_ns=release['lo'],allow_hi_ns=release['hi'],
        scheduled_revoke_ns=plan['scheduled_ns'],scheduled_grant_ns=plan['regrant_ns'],
        timings=durations,policy={x['k']:{key:x[key] for key in ('pre_ns','post_ns')} for x in policies},
        detached_observed=links['observer'][-1]['empty_after']==3)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('directory',type=Path)
    parser.add_argument('--node',choices=('A','B'),required=True)
    parser.add_argument('--inventory',type=Path,required=True)
    parser.add_argument('--agent',required=True)
    parser.add_argument('--controller',required=True)
    args=parser.parse_args()
    result=verify(args.directory,args.node,load(args.inventory.read_bytes()),args.agent,args.controller)
    print(json.dumps(result,sort_keys=True,allow_nan=False,indent=2))


if __name__=='__main__':
    main()
