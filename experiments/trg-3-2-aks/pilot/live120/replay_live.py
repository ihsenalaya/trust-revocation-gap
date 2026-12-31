"""Private offline replay of C11 or C12. A retained ACK after timeout stays late."""
from collections import Counter
import argparse,base64,json,re,sys,types
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build_live as l
from build_live import need,one,prep,sha,read,tag,scope,m
import recovery_verify as rv
import replay as previous
q=m.q
NS=10**9
EPS=q.v.EPS

def reader(n,pin,proof):
    body=prep.pinned(l.P/'read_pending/replay.py','6cb36215f20d42771a057c7012e2eb03cc8f5b15402583c5b95413f2634f662b')
    body=body[body.index('def reader('):body.index('def inspect(')]
    extra='''    replace("p['duration_s']==80", "p['duration_s']==216")
    replace("'no_network_recovery_phase'", "'no_recovery_after_final_revocation'")
'''
    if n==12:extra+='''    replace("labels={'trg31.io/target':'target'}","labels={'trg31.io/target':'target-b'}")
'''
    body=one(body,'    # Only the body',extra+'    # Only the body')
    env=dict(q.__dict__)
    exec(compile(body,'live-reader','exec'),env)
    x=env['reader'](n,pin,proof)
    if n==12:
        x.signed=m.signed
        x.resource=m.resource
        vcopy=types.ModuleType('verify_b')
        vcopy.__dict__.update(q.v.__dict__)
        vcopy.resource=m.resource
        vcopy.decision=types.FunctionType(q.v.decision.__code__,vcopy.__dict__)
        x.v=vcopy
        x.strict_channel=types.FunctionType(q.strict_channel.__code__,dict(q.strict_channel.__globals__,v=vcopy))
    history=prep.pinned(l.P/'direct/inspect_c05.py',q.PINS['inspect_c05.py'])
    history=history[history.index('def history('):history.index('def sensors(')]
    history=one(history,"    t0,=[x for x in events if x['state']=='REVOKED']",'''    initial,t0=[x for x in events if x['state']=='REVOKED']
    restored=next(x for x in events if x['generation']>initial['generation'] and x['state']=='TRUSTED')
    need(initial['generation']>=p['generation'] and p['start_ns']<initial['utc_ns']<restored['utc_ns']<t0['utc_ns']
         and journal[initial['generation']-1][0]['state']=='TRUSTED','two withdrawals')
    timeline.update(journal=journal, initial=initial, restored=restored, final=t0)
''')
    exec(compile(history,'live-history','exec'),x.__dict__)
    x.traces=[];x.timeline={}
    old=x.transport
    def track(plan,logs,rows,*a):
        x.traces.extend(rows)
        return old(plan,logs,rows,*a)
    x.transport=track
    return x

def complete(d,copies,prefix):
    n=l.number(d); cf,i,p,t=l.validate(d)
    need(t['prefix_sha256']==prefix[0]==prefix[1] and read(d/'log-start/precheck.json')==p and
         all((d/k).read_bytes()==v for k,v in l.bound(d).items()) and read(d/'log-start/retry.json')==t,'activation')
    for a,b in (('prefix.json','precheck.json'),('retry.json','retry.json')):
        need((d/a).read_bytes()==(d/'log-start'/b).read_bytes(),'activation bytes')
    ra=d/'reassembled'; cap=ra/'capture'
    f=l.parts(n)
    body,record,members=f.assemble(d/'parts')
    h=sha(body)
    need(h==copies[0]==copies[1] and f.read(ra/'capture.tgz',16*1024*1024)==body,'copies')
    files=f.unpack(body)
    f.identify(files)
    pin=sha(files['SHA256SUMS'])
    need(set(files)=={k.name for k in cap.iterdir()} and
         all(f.read(cap/k,len(b)+1)==b for k,b in files.items()) and
         f.read(ra/'parts.jsonl',131072)==record and read(ra/'transport.json')==dict(scope='private-capture-transport-only',
           run=scope(n),capture_sha256=h,capture_bytes=len(body),manifest_sha256=pin,parts_sha256=sha(record),
           fragments=members,files=len(f.FILES)),'archive')
    get=lambda k:f.load(files[k+'.json'])
    for k in ('settings.json','inventory.json'):
        need((d/k).read_bytes()==files[k],'configuration')
    for pr in p['probes']:
        hold=read(d/'log-start'/('hold-'+pr['ns']+'.json'))
        after=read(d/'log-drive'/(pr['ns']+'.json'))
        need(pr['ns']==hold['ns'] and pr['uid']==hold['uid']==after['uid'] and len({pr['rv'],hold['rv'],after['rv']})==3,'projection')
    for k,stage in [('status.json','log-start'),('agent-created.jsonl','log-start'),('guard.json','log-start'),
                    ('driver.json','log-drive'),('plan.json','log-drive')]:
        need((d/stage/k).read_bytes()==files[k],'transport links')
    for role in (*q.v.ROLES,'observer'):
        pod=get(role)
        opening=(d/'log-drive'/(role+'.open.json')).read_bytes()
        need(files[role+'.jsonl'].startswith(opening) and opening==files[role+'.jsonl'].split(b'\n',1)[0]+b'\n'
             and f.load(opening)['plan']==sha(files['plan.json'].rstrip(b'\n')),'open bytes and plan')
        need(pod['metadata']['uid']==read(d/'log-drive'/(role+'.json'))['metadata']['uid'] and
             [v['configMap']['name'] for v in pod['spec']['volumes'] if v['name']=='plan']==
             ['trg31-probes'+('-b' if n==12 else '')],'plan and listener')
    for role in ('controller','webhook','source','agent'):
        env=get(role)['spec']['containers'][0]['env']
        expected=dict(TRG32_JOURNAL_NAME=scope(n),TRG32_JOURNAL_UID=i['journal_uid'],TRG31_WORKLOAD='target'+('-b' if n==12 else ''))
        expected.update(TRG32_CLUSTER_UID=i['cluster_uid'],TRG32_NAMESPACE_UID=i['namespace_uid'])
        if role=='agent':
            expected.update(TRG32_RUN=tag(n),TRG32_NODE_NAME=i['nodes'][0],TRG32_NODE_BOOT=i['boots'][0],
                TRG32_TARGET_POD_UID=get('target')['metadata']['uid'])
        for key,value in expected.items():
            need([e.get('value') for e in env if e['name']==key]==[value],'identity')
    target=get('target'); init,=target['status']['initContainerStatuses']
    link=read(d/'log-start/target.json')
    need(link==dict(uid=target['metadata']['uid'],name=target['metadata']['name'],node=target['spec']['nodeName'],
                     cid=target['status']['containerStatuses'][0]['containerID']) and link['uid'] not in t['prior_pods']
         and target['status']['qosClass']=='BestEffort' and init['restartCount']==0 and init['state']['terminated']['exitCode']==0
         and init['imageID'].split('@')[-1]==cf['images']['gate'].split('@')[-1],'target or gate')
    signed=q.r if n==11 else m.signed
    chain=types.FunctionType(rv.chain.__code__,dict(rv.chain.__globals__,r=signed))
    commits=list(rv.read_commits(cap/'controller.jsonl'))
    j=get('journal')
    proof=chain(cf,i,p,commits,j)
    channel=get('trg31-decision');anchor=get('trg31-anchor')
    ata=get('assessment')
    need(proof['initial_generation']==t['prior_generation'] and proof['revoked']==2 and proof['state']=='REVOKED' and
         ata['metadata']['uid']==i['assessment_uid'] and ata['spec']==read(d/'basis.json')['own']['ata']['spec'] and
         ata['status']['trustState']=='REVOKED' and ata['status']['observedGeneration']==ata['metadata']['generation']
         and channel['data']['generation']==str(proof['final_generation']) and channel['data']['operational']=='applied'
         and channel['data']['state']=='REVOKED' and anchor['data']['record']==j['data']['record'],'final withdrawal')
    for old,live in zip(p['local'],(anchor,channel),strict=True):
        need((old['name'],old['uid'])==(live['metadata']['name'],live['metadata']['uid']),'local UID')
        md=live['metadata']
        suffix='-b' if n==12 else ''
        need(md['namespace']=='trg31-protected' and not md.get('deletionTimestamp') and
             not md.get('ownerReferences') and ata['metadata']['name']=='assessment'+suffix and
             md['labels']=={'trg31.io/target':'target'+suffix,'trg31.io/manager':'controller31',
                           'trg31.io/assessment':i['assessment_uid'],'trg31.io/workload':i['workload_uid']},
             'foreign authorization channel')
    for key in ('np','cnp'):
        need(get(key)['metadata']['uid']==anchor['metadata']['annotations']['trg31.io/'+key+'-uid'],'policy ownership')
    first=read(d/'log-start/commit.json'); grant=read(d/'log-start/channel.json')
    recorded=[z for z in commits if z['rv']==first['metadata']['resourceVersion']]
    need(len(recorded)==1 and first['metadata']['uid']==i['journal_uid'] and first['data']==recorded[0]['data'] and
         grant['data']['generation']==str(recorded[0]['generation']) and grant['data']['state']=='TRUSTED' and
         grant['data']['operational']=='applied' and grant['metadata']['uid']==channel['metadata']['uid'],'admission')
    return n,pin,proof,cap,h,commits,get('plan')

def issued(log,mode):
    row,=re.findall(r' committed (\w+) v([0-9]+) sha=([0-9a-f]{64}) utc_ns=([0-9]{19})',log.decode())
    need(row[0]==mode,'wrong action')
    return int(row[1]),row[2],int(row[3])
def stderr(d):
    return base64.b64decode((d/'reply.private').read_bytes().strip().splitlines()[-1],validate=True)
def commands(d,x,plan):
    drive=d/'log-drive';start=d/'log-start'; h=x.timeline
    auth=read(drive/'denied.json')
    need(auth['data']['state']=='REVOKED' and auth['data']['operational']=='applied' and
         auth['data']['generation']==str(h['initial']['generation']) and auth['uid']==read(start/'channel.json')['metadata']['uid'],'initial withdrawal')
    first=next(v[0] for v in h['journal'].values() if v[0]['state']=='TRUSTED')
    entries=[('grant',first,stderr(start),'trusted'),('initial',h['initial'],(drive/'initial-withdrawal.log').read_bytes(),'revoked'),
      ('restore',h['restored'],(drive/'restore.log').read_bytes(),'trusted'),('final',h['final'],stderr(drive),'revoked')]
    result={}
    for name,e,log,mode in entries:
        val,digest,utc=issued(log,mode)
        row=h['journal'][e['generation']][1]
        r=json.loads(row['data']['record'])
        need(val==r['Version']==x.rec.ns(r['Issued']) and digest==r['Digest'] and
             val<=utc+EPS and val<=e['utc_ns']+EPS,'explicit authorization or withdrawal not consumed')
        result[name]=dict(generation=e['generation'],issued=val-plan['start_ns'],committed=utc-plan['start_ns'],
                         decided=e['utc_ns']-plan['start_ns'],persisted=[row[k][1]-plan['start_ns'] for k in ('pre','post')])
    phase=read(drive/'restore-clock.json')
    need(phase['scheduled']<=phase['actual']<=phase['scheduled']+NS and
          phase['actual']<=result['restore']['issued']+plan['start_ns']+EPS and
          plan['start_ns']+18*NS<=phase['scheduled']<plan['start_ns']+22*NS and
          (phase['scheduled']-phase['tick']-300000000)%(4*NS)==0,'grant scheduling')
    return result

def signed_epoch(x,kind):
    cmd=x.timeline[kind]
    stamp=cmd['utc_ns']; required=kind=='restored'
    frames=[z for z in x.signed_events if z['generation']>=cmd['generation'] and z['allow']==required
            and not z['expired'] and z['updated'] and not z['pending']
            and x.timeline['journal'][z['generation']][0]['state']==cmd['state']]
    if kind=='initial':
        frames=[z for z in frames if z['generation']==cmd['generation']]
    if not frames:return None
    z=frames[0]
    lo,hi=q.episodes.active_utc(z)
    need(0<z['requested_mono_ns']<=z['received_mono_ns']<=z['active_lo_ns']<=z['active_hi_ns'],'activation ordering')
    return dict(seq=z['seq'],generation=z['generation'],T1_ns=x.pair_gap(z['received_mono_ns'],z['received_mono_ns'],cmd),
                T2_ns=x.pair_gap(z['active_lo_ns'],z['active_hi_ns'],cmd),low=lo,high=hi)

def window(rows,a,b):
    # Same boot. Only use requests and their first terminal result unambiguously inside this window.
    return [z for z in rows if z['attempt_ns']>a+EPS and z['result_ns']<b-EPS]
def counters(xs):
    return dict(n=len(xs),ok=sum(z['outcome']=='ok' for z in xs),failed=sum(z['outcome']!='ok' for z in xs),
                closed=sum(z['outcome']=='closed' for z in xs),late=sum(z['outcome']!='ok' and z['reply_ns'] is not None for z in xs),
                received=sum(z['received_ns'] is not None for z in xs),sent=sum(z['sent_ns'] is not None for z in xs))
def group(rows):
    return {('_'.join((a,b,mode))):[z for z in rows if (z['src'],z['dst'],z['mode'])==(a,b,mode)]
               for a,b in q.v.PAIRS for mode in q.v.MODES}

def evidence(x,commits,p,res):
    h=x.timeline
    ev=x.signed_events
    first,start,stop=[h[k]['utc_ns'] for k in ('initial','restored','final')]
    origin=p['start_ns']
    first_cut=signed_epoch(x,'initial');release=signed_epoch(x,'restored');last=signed_epoch(x,'final')
    need(first<start<stop and h['restored']['generation']>h['initial']['generation'] and last,'times')
    temporary=first_cut and first_cut['high']+EPS<start
    restored=release and release['high']+EPS<stop
    all_traces=group(x.traces)
    flows={}
    for key,rows in all_traces.items():
        need(len(rows)==p['duration_s']*4 and [z['seq'] for z in rows]==list(range(len(rows))),'sequence')
        available=window(rows,start,stop)
        before=[v for v in rows if v['result_ns']<first-EPS]
        need(len(before)>=5 and all(z['outcome']=='ok' for z in before[:5]),'baseline')
        continuity=previous.stream_summary(available,origin,stop,EPS) if available else None
        after_unblock=window(rows,release['high'],stop) if restored else []
        after_ack=window(rows,h['journal'][h['restored']['generation']][1]['post'][1],stop)
        old=window(rows,first_cut['high'],start) if temporary else []
        delayed=[v for v in old if v['received_ns'] and v['received_ns']>start+EPS]
        delivered=[v for v in old if v['received_ns'] and v['received_ns']<start-EPS]
        stable=x.v.first_stable(old) if temporary else None
        episodes=continuity['episodes'] if continuity else []
        after_success=next((v for v in available if v['outcome']=='ok'),None)
        first_on=next((v for v in after_unblock if v['outcome']=='ok'),None)
        post=[v for v in rows if v['attempt_ns']>last['high']+EPS]
        flows[key]=dict(all=counters(rows),before_first=counters(before),
            first_closed=counters(old) if temporary else None,
            stable_closed_from_first_ns=[stable['start_ns']-first,stable['confirmed_ns']-first] if stable else None,
            received_in_denial=len(delivered) if temporary else None,received_deferred=len(delayed) if temporary else None,
            received_deferred_seq=[v['seq'] for v in delayed],
            deferred_acked=sum(v['reply_ns'] is not None for v in delayed),
            from_restored_decision=counters(available),from_restored_signed_commit=counters(after_ack),
            from_restored_activation=counters(after_unblock) if restored else None,
            from_final_activation=counters(post), span_ns=continuity['observed_pre_span_ns'] if continuity else None,
            first_success_from_restore_ns=after_success['result_ns']-start if after_success else None,
            first_success_after_map_from_restore_ns=first_on['result_ns']-start if first_on else None,
            interruption_episodes=episodes)
    def agg(role):
        sel=[r for k,r in flows.items() if role in k]
        need(len(sel)==4,'four flows')
        def merge(label):
            if any(row[label] is None for row in sel):return None
            return {k:sum(r[label][k] for r in sel) for k in sel[0][label]}
        return dict(all=merge('all'),before_first=merge('before_first'),first_closed=merge('first_closed'),
               from_restored_decision=merge('from_restored_decision'),
               from_restored_signed_commit=merge('from_restored_signed_commit'),
               from_restored_activation=merge('from_restored_activation'),from_final_activation=merge('from_final_activation'),
               received_during_denial=sum(v['received_in_denial'] for v in sel) if temporary else None,
               received_deferred=sum(v['received_deferred'] for v in sel) if temporary else None,
               deferred_acked=sum(r['deferred_acked'] for r in sel),
               interruptions=sum(len(v['interruption_episodes']) for v in sel),
               recovered=sum(not y['right_censored'] for v in sel for y in v['interruption_episodes']))
    known={z['generation']:z for z in commits}
    samples=[z for z in ev if start+EPS<z['utc_ns']<stop-EPS]
    need(samples,'no signed renewal trace')
    delayed=[z['seq'] for z in samples if z['allow'] and z['generation']+1 in known and
             known[z['generation']+1]['post'][2]<z['mono_lo_ns']]
    pend=[k for k in res['agent']['pending_renewals']['episodes']
               if start+EPS<origin+k['active_from_origin_ns'][0] and origin+k['active_from_origin_ns'][1]<stop-EPS]
    target,witness=agg('target'),agg('witness')
    horizon=all(v['span_ns'] and v['span_ns']>120*NS+EPS for v in flows.values())
    continuity='FAIL' if target['from_restored_decision']['failed'] or witness['all']['failed'] else ('PASS' if horizon and restored else 'INCONCLUSIVE')
    return dict(duration_s=p['duration_s'],traffic_before_initial_creation='NOT_RUN',observation='same Pod in-band reauthorization',
        intervals_ns_from_plan=dict(initial=first-origin,restored=start-origin,final=stop-origin),
        signed_transitions={k:({**{a:b for a,b in z.items() if a not in ('low','high')},
                'activation_from_origin_ns':[z['low']-origin,z['high']-origin]} if z else None) for k,z in
                 (('initial',first_cut),('restored',release),('final',last))},
        starts_under_traffic=bool(temporary and all(v['first_closed']['n']>=5 for v in flows.values())),
        from_restored_decision_to_final_ns=stop-start,at_least_120s_by_stream=bool(horizon),continuity=continuity,
        renewal=dict(observations=len(samples),pending_generations=sorted({z['generation'] for z in samples if z['pending']}),
            expired=sum(z['expired'] for z in samples),unavailable=sum(z['reason']=='decision_unavailable' for z in samples),
            delayed_allow_samples=delayed,reason=dict(Counter(z['reason'] for z in samples)),
            post_restore_pending=[z['generation'] for z in pend]),
        target=target,witness=witness,streams=flows)

def mixed(events,journal,diag):
    # Both the previous mixed-channel case and the new ahead case use
    # channel_mixed. The signed envelope cannot identify the branch.
    by_seq={x['seq']:x for x in events}
    spans=[]
    for row in diag['signed_diagnostics']:
        if row['stage']!='channel_mixed':continue
        z=by_seq[row['seq']]
        need(z['reason']=='decision_unavailable' and z['allow'] is False and
             not z['pending'] and len(row['gets'])==4,'mixed denial')
        follow=by_seq.get(z['seq']+1)
        retry=follow and follow.get('read32',{}).get('retry_of')==z['seq']
        accepted=bool(retry and follow['allow'])
        if accepted:
            g=follow['generation']
            need(g>z['generation'] and journal[g][0]['state']=='TRUSTED'
                 and follow['record_sha256']==journal[g][1]['record_sha256']
                 and follow['proof_sha256']==journal[g][3],'mixed reauthorization')
        spans.append(dict(denial_seq=z['seq'],generation=z['generation'],
             retry_seq=follow['seq'] if retry else None,reauthorized=accepted,
             generation_delta=follow['generation']-z['generation'] if accepted else None,
             branch='unobservable_same_signed_stage'))
    return spans

def verify(d,copies,prefix):
    n,pin,proof,cap,h,commits,plan=complete(d,copies,prefix)
    x=reader(n,pin,proof)
    x.cap_root=cap
    res=x.examine(d,cap,None,pin)
    need(res['agent']['object_sha256']==q.OBJECT05 and
         res['timing']['revocation_generation']==proof['final_generation'],'kernel or journal disagreement')
    diag=m.continuation_code()
    origin=plan['start_ns']
    res['agent']['read32']=diag['correlate'](diag['read_traces'](x.signed_events),x.signed_events,commits,origin,
                origin+res['timing']['T0_since_origin_ns'])
    res['agent']['channel_mixed']=mixed(x.signed_events,x.timeline['journal'],res['agent']['read32'])
    data=evidence(x,commits,plan,res)
    data['source']=commands(d,x,plan)
    res.update(verified_archive=True,selected_worker=n-11,archive_sha256=h,live120=data)
    res['limitations'].append('intentional_temporary_denial_in_standard_31_baseline')
    need(sha((d/'reassembled/capture.tgz').read_bytes())==h and
         sha((cap/'SHA256SUMS').read_bytes())==pin,'archive changed')
    return res

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('directory',type=Path)
    for k in ('copies','prefix'):cli.add_argument('--'+k,nargs=2,required=True)
    arg=cli.parse_args()
    print(json.dumps(verify(arg.directory,arg.copies,arg.prefix),sort_keys=True,allow_nan=False))
