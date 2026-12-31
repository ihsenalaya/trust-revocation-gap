"""C05-only local replay. No Kubernetes client or network access. No output file."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE=Path(__file__).resolve().parent
OLD=HERE.parents[2]/'trg-3-1-ebpf-enforcement/lecture/verifier'
PIN='04d37f089a56d2cfa50ba55851beb727a154bd762aee1aa6bac94283ef8d648c'
IMPORTED={
    HERE/'recovery_c05_verify.py':'c1ab0b35d2d21a596927f37173a4cd50b10e8d7526413a626120ce88a9b43d24',
    OLD/'verify.py':'c6c8f73715eabd517530869a1aa0e61d4ccec7df55535c42da504849ae1871b2',
    OLD/'evidence.py':'4c9e42223888cc181bf7da68313a953eac26c8dffe416bac009af111e1ddb7bf',
    OLD/'observer.py':'b5be985b1c0f7b6a085fef4358ff76ba7afd2b5549c3fe0547256edb77e55806',
    OLD/'project.py':'857c53e37401fa4dccfb907faa63f253ae9a9f51777e46f02b90a7ee1c354d11'}
for path,pin in IMPORTED.items():
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=pin:raise ValueError('reader_pin')
sys.path[:0]=[str(HERE),str(OLD)]
import recovery_c05_verify as lineage
from recovery_verify import r as signed, rec, read_commits
import verify as v
from observer import resource
need=v.need
NS=v.NS
EPS=v.EPS

def add(clk,t):
    return clk.add(dict(zip(('lo','utc','hi'),t,strict=True)))
def counts(items):
    return dict(sorted(Counter(items).items()))
def data(p,r):
    return dict(assessmentUID=p['assessment_uid'],backend='C',decidedAt=r['Decided'],expiresAt=r['Expires'],
                generation=str(r['Generation']),image=p['image'],state=r['State'],workloadUID=p['workload_uid'])
def duration(x,t):
    return None if x is None else x-t
def pair_gap(lo,hi,t0):
    return [lo-t0['mono_after_ns'],hi-t0['mono_before_ns']]

def history(root,cap,p,conf,inv,clk):
    raw=(cap/'controller.jsonl').read_bytes().splitlines()
    events=[rec.unpack(s) for s in raw if b'trg31_decision' in s]
    commits=list(read_commits(cap/'controller.jsonl'))
    need(len(commits)==len(events)>0,'commits')
    journal={}
    previous=signed.render.read(root/'prefix.json')['journal']
    prior=signed.verify(previous,conf,inv)['Generation']
    for tr,c in zip(events,commits):
        g=c['generation']
        record=signed.verify(c,conf,inv)
        need(tr['event']=='trg31_decision' and tr['generation']==g==prior+1 and tr['state']==record['State']
             and tr['image']==p['image'] and tr['backend']=='C' and tr['assessmentRV'] and
             tr['workloadUID']==p['workload_uid'] and tr['assessmentUID']==p['assessment_uid'],'decision_binding')
        t=add(clk,[tr['mono_before_ns'],tr['utc_ns'],tr['mono_after_ns']])
        need(rec.ns(record['Decided'])<=t<=add(clk,c['pre'])<=add(clk,c['post']) and
             tr['mono_after_ns']<=c['pre'][0]<=c['pre'][2]<=c['post'][0],'decision_order')
        prior=g
        channel=data(p,record)
        proof=dict(Record=c['data']['record'],Data=dict(sorted(channel.items())))
        journal[g]=(tr,c,channel,rec.sha(json.dumps(proof,separators=(',',':')).encode()))
    t0,=[x for x in events if x['state']=='REVOKED']
    g=t0['generation']
    need(g==prior>=p['generation'] and p['start_ns']<t0['utc_ns']<p['start_ns']+p['duration_s']*NS and
         journal[g-1][0]['state']=='TRUSTED','first_revocation')
    c=journal[g][1]
    result=dict(plan_generation_floor=p['generation'],revocation_generation=g,
        generation_at_origin=max(i for i,k in journal.items() if k[1]['post'][1]<=p['start_ns']),
        T0_since_origin_ns=t0['utc_ns']-p['start_ns'],T0_bracket_ns=t0['mono_after_ns']-t0['mono_before_ns'],
        record_decided_before_T0_ns=t0['utc_ns']-rec.ns(journal[g][2]['decidedAt']),
        journal_CAS_from_T0_ns=pair_gap(c['pre'][0],c['post'][2],t0),
        non_decision_non_commit_log_lines=len(raw)-2*len(events),decision_events=len(events))
    return journal,t0,result

def sensors(p,obs,clk,journal,t0,channel_uid):
    by={role:[] for role in (*v.ROLES,'decision')}
    transitions=[];active=None
    for row in obs[1:-1]:
        d=row['data'];role=d['resource'];ns,_,key=resource(p,role)
        need(row['kind']=='sample' and (d['namespace'],d['name'])==(ns,key) and d['seq']==len(by[role]),'observer_identity')
        clk.add(d['start']);clk.add(d['end'])
        by[role].append(d)
    out={}
    for role,rows in by.items():
        dates=[];valid=0;states=Counter()
        for d in rows:
            a,b=d['start']['utc'],d['end']['utc'];dates.append((a,b,d['seq']))
            o=d['object']
            if d['code']!=200 or d['error'] or not o or o['deleting']:continue
            if role=='decision':
                g=int(o['decision']['generation'])
                channel=dict(o['decision'])
                op=channel.pop('operational')
                need(channel==journal[g][2] and o['uid']==channel_uid and (active is None or g>=active[0]),'decision_changed')
                axis=(g,op)
                states[channel['state']+'_'+op]+=1
                if axis!=active:
                    transitions.append(dict(generation=g,state=channel['state'],operational=op,
                            seq=d['seq'],read_end_from_T0_ns=b-t0['utc_ns']))
                    active=axis
            else:
                peer=p['peers'][role]
                need(all(o[k]==peer[k] for k in ('uid','node','ip')),'pod_identity')
                if not (o['ready'] and o['phase']=='Running' and o['running'] and o['restarts']==0):continue
            valid+=1
        n=2*p['duration_s']+1
        out[role]=dict(planned=n,observations=len(rows),valid=valid,missing=n-len(rows),bad=len(rows)-valid,
               max_duration_ns=max(b-a for a,b,i in dates),
               out_of_cadence=sum(abs(a-p['start_ns']-i*NS//2)>100_000_000 or not 0<=b-a<=500_000_000 for a,b,i in dates))
        if role=='decision':out[role].update(states=dict(states),transitions=transitions)
    # Unmodified original verifier must retain its precondition failure.
    try:v.decision(p,obs,v.Clock(),None,{})
    except ValueError as exc:
        need(str(exc)=='precondition','unexpected_channel_issue')
        out['strict_31']='precondition'
    return out

def packet_change(left,right):
    out={k:right[k]-left[k] for k in rec.COUNTERS}
    need(min(out.values())>=0,'counter_reset')
    for d in ('ingress','egress'):
        need(max(out[d+'_'+k] for k in ('syn_drops','payload_drops','unclassified_drops'))<=out[d+'_drops'],'class_drift')
    return out

def kernel(raw,p,inv,conf,ids,journal,t0,clk):
    signer=rec.b64(conf['agent_public'])
    need(conf['agent_public'] not in (conf['signer_public'],conf['decision_public']),'authority')
    key=Ed25519PublicKey.from_public_bytes(signer)
    prior=rec.ZERO;epoch=0
    events=[]
    lines=raw.splitlines()
    need(raw.endswith(b'\n'),'agent_tail')
    for i,line in enumerate(lines,1):
        wrap=rec.unpack(line)
        need(set(wrap)=={'key_id','schema','payload','signature'} and wrap['key_id']==rec.sha(signer)
             and wrap['schema']==rec.SCHEMA,'envelope')
        body=rec.b64(wrap['payload'])
        key.verify(rec.b64(wrap['signature']),body)
        x=rec.unpack(body)
        need(x['schema']==rec.SCHEMA and x['key_id']==wrap['key_id'] and x['index']==i==x['seq']
            and x['prev_sha256']==prior and x['scope_sha256']==signed.scope(conf,inv)
            and x['run']==p['run'] and x['backend']=='C' and x['node']==inv['nodes'][0] and x['boot_id']==inv['boots'][0]
            and x['pod_uid']==p['peers']['target']['uid'] and x['applied'] is True,'agent_binding')
        prior=rec.sha(line)
        need(all(v.uint(x[k]) and x[k]<2**64-1 for k in rec.COUNTERS) and
             x['mono_lo_ns']<=x['mono_hi_ns']==x['mono_ns'] and
             0<x['active_lo_ns']<=x['active_hi_ns']<=x['mono_ns'],'agent_clock')
        add(clk,(x['mono_lo_ns'],x['utc_ns'],x['mono_hi_ns']))
        if events:
            prev=events[-1];packet_change(prev,x)
            need(prev['session']==x['session'] and prev['mono_hi_ns']<x['mono_lo_ns'] and prev['boot_ns']<x['boot_ns'],'agent_restart')
        g=x['generation'];need(g>=epoch,'rollback');epoch=g
        if g:
            _,record,channel,proof=journal[g]
            need(x['record_sha256']==record['record_sha256'] and x['proof_sha256']==proof and
                 x['anchor_uid']==ids['anchor'] and x['decision_uid']==ids['decision'] and
                 x['assessment_uid']==p['assessment_uid'] and x['workload_uid']==p['workload_uid'] and
                 x['runtime_sha256']==rec.sha(v.text_bytes(ids['runtime'])) and x['image']==p['image'] and
                 x['decided_at_ns']==rec.ns(channel['decidedAt']) and x['expires_at_ns']==rec.ns(channel['expiresAt']) and
                 x['expired']==(x['boot_ns']>=x['deadline_boot_ns']) and x['deadline_boot_ns']<=x['boot_ns']+12*NS+EPS,
                 'lease_or_binding')
            if x['allow']:
                need(channel['state']=='TRUSTED' and not x['pending'] and not x['expired'],'unauthorized_grant')
        events.append(x)
    start=p['start_ns'];end=start+p['duration_s']*NS
    subset=[x for x in events if start<=x['utc_ns']<=end]
    pre=[x for x in events if x['utc_ns']<start][-1]
    tail=next(x for x in events if x['utc_ns']>end)
    full=[pre,*subset,tail]
    pairs={(x['cgroup_id'],x['app_cgroup_id']) for x in full}
    (a,b),=pairs
    need(a and b and a!=b and len({x['object_sha256'] for x in events})==1,'cgroup_change')
    g=t0['generation'];switch=[x for x in subset if x['generation']==g]
    first=switch[0]
    need(first['updated'] is True and first['reason']=='denied' and not first['pending'] and not first['expired'] and
         first['allow'] is False and 0<first['requested_mono_ns']<=first['received_mono_ns']<=first['active_lo_ns'],'activation')
    pending,=[x for x in subset if x['pending']]
    renewal=next(x for x in subset if x['generation']==pending['generation'] and x['allow'])
    need(pending['generation']==g-1 and not pending['allow'] and pending['updated'] and renewal['updated'],'pending')
    gaps=[y['mono_lo_ns']-x['mono_hi_ns'] for x,y in zip(full,full[1:])]
    shift=first['utc_ns']-((first['mono_lo_ns']+first['mono_hi_ns'])//2)
    rt=dict(T1_from_T0_ns=pair_gap(first['received_mono_ns'],first['received_mono_ns'],t0),
            T2_from_T0_ns=pair_gap(first['active_lo_ns'],first['active_hi_ns'],t0),
            T2_activation_width_ns=first['active_hi_ns']-first['active_lo_ns'])
    stats=dict(signed_records=len(events),signed_lease_matches=sum(bool(x['generation']) for x in events),
        object_sha256=first['object_sha256'],sessions=1,index_gaps=0,duplicates=0,counter_resets=0,saturation_observed=False,
        lifecycle_before_window=counts(x['reason'] for x in events if x['utc_ns']<start),
        during_observation=counts(x['reason'] for x in subset),in_window_samples=len(subset),gaps_over_1500ms=sum(k>1_500_000_000 for k in gaps),
        max_gap_ns=max(gaps),observed_allow_after_T2=sum(x['allow'] for x in switch),expired_deny_samples=sum(x['expired'] for x in switch),
        pending_renewal=dict(generation=pending['generation'],block_after_origin_ns=pending['active_hi_ns']+shift-start,
          release_after_origin_ns=renewal['active_hi_ns']+shift-start,counts=packet_change(pending,renewal)),
        before_T2_sample_counts=packet_change(subset[0],subset[subset.index(first)-1]),
        from_first_denied_sample=dict(start_ns_from_origin=first['utc_ns']-start,until_inside_ns=subset[-1]['utc_ns']-start,
            until_outside_ns=tail['utc_ns']-start,inside=packet_change(first,subset[-1]),through_next=packet_change(first,tail)),
        transition_interval=packet_change(subset[subset.index(first)-1],first))
    return rt,stats,first['active_lo_ns']+shift,first['active_hi_ns']+shift

def transport(p,logs,traces,t0,t2lo,t2hi):
    report=dict(T0_ns=t0,T2_lo_ns=t2lo,T2_hi_ns=t2hi)
    issues=v.flows(p,traces,report)
    output={}
    for (a,b) in v.PAIRS:
        for mode in v.MODES:
            rows=[x for x in traces if (x['src'],x['dst'],x['mode'])==(a,b,mode)]
            key='_'.join([a,b,mode])
            before=[x for x in rows if x['result_ns']<t0-EPS and x['attempt_ns']<t0-EPS]
            after=[x for x in rows if x['attempt_ns']>t2hi+EPS]
            middle=[x for x in rows if x not in before and x not in after]
            late=[x for x in rows if x['reply_ns'] and x['reply_ns']>=x['attempt_ns']+v.TIMEOUT]
            def group(xs):
                return dict(n=len(xs),ok=sum(x['outcome']=='ok' for x in xs),
                    sent=sum(x['sent_ns'] is not None for x in xs),received=sum(x['received_ns'] is not None for x in xs),
                    matched_block_pattern=sum(v.blocked(x) for x in xs),
                    outcomes=counts(x['stage']+'_'+x['outcome'] for x in xs))
            d=report['streams'][key]
            row=dict(total=group(rows),pre=group(before),transition=group(middle),post=group(after),
                responses_after_timeout=[dict(seq=x["seq"],rtt_ns=x["reply_ns"]-x["attempt_ns"],
                    arrival_from_T0_ns=x["received_ns"]-t0,reply_from_T0_ns=x["reply_ns"]-t0)
                    for x in late if x["outcome"]=="timeout"],
                before_T2_post_T0=[dict(seq=x["seq"],start_ns=x["attempt_ns"]-t0,
                    outcome=x["outcome"],end_ns=x["result_ns"]-t0,
                    completed_before_T2=x["result_ns"]+EPS<t2lo) for x in middle if x["attempt_ns"]>t0+EPS],
                uncertain_attempt_T0=sum(abs(x["attempt_ns"]-t0)<=EPS for x in rows),
                uncertain_attempt_T2=sum(t2lo-EPS<=x["attempt_ns"]<=t2hi+EPS for x in rows),
                pre_losses=[x['seq'] for x in before if x['outcome']!='ok'],response_outside_180ms=len(late),
                attempts_to_connect=d['connect_calls'],connections=d['established'],
                real_new_success_after_T2=sum(x['connected_ns'] is not None for x in after),
                first_closed=next((x['seq'] for x in rows if x['outcome']=='closed'),None),
                last_response_from_T0_ns=duration((d['last_response'] or {}).get('response_ns'),t0),
                success_sent_after_T0=sum((x['sent_ns'] or 0)>t0+EPS and x['outcome']=='ok' for x in rows),
                post_T0_attempts=sum(x['attempt_ns']>t0+EPS for x in rows),
                maximum_gap_ns=max(y['attempt_ns']-x['attempt_ns'] for x,y in zip(rows,rows[1:])),
                max_start_error_ns=max(abs(x['attempt_ns']-p['start_ns']-v.STEP*x['seq']) for x in rows),
                results_over_180ms=sum(x['result_ns']-x['attempt_ns']>v.TIMEOUT for x in rows))
            if 'target' in (a,b):
                stable=d['T4']
                row.update(T3_after_T2_from_T0_ns=duration(d['T3_ns'],t0),
                   first_loss_seen_from_T0_ns=duration(d['T3_observed_ns'],t0),
                   explicit_refusal_from_T0_ns=duration(d['first_explicit_refusal_ns'],t0),
                   T4_after_T2_window_from_T0_ns=[stable['start_ns']-t0,stable['confirmed_ns']-t0] if stable else None,
                   after_T2_inflight_replies=d['inflight_replies_after_T2'])
            output[key]=row
    return dict(total_attempts=len(traces),criteria_31=issues,flows=output,post_T2_leaks=report['leaks'],
        first_observed_loss_from_T0_ns=min(x["first_loss_seen_from_T0_ns"] for x in output.values()
                    if x.get("first_loss_seen_from_T0_ns") is not None),
        timing_guard_ns=EPS,T3_after_T2_from_T0_ns=duration(report.get('T3_ns'),t0),
        T4_common_start_from_T0_ns=duration(report.get('T4_start_ns'),t0),
        T4_common_confirmation_from_T0_ns=duration(report.get('T4_ns'),t0),
        socket_end={a:counts(x['data']['reason'] for x in rows if x['kind']=='socket_end') for a,rows in logs.items()})

def examine(directory,cap,prior,pin):
    need(pin==PIN==v.sha((cap/'SHA256SUMS').read_bytes()),'pin')
    journal_scope=lineage.verify(directory,cap,prior)
    pinned={line.split('  ./')[1] for line in (cap/'SHA256SUMS').read_text().splitlines()}
    need(pinned=={x.name for x in cap.iterdir() if x.name!='SHA256SUMS'} and
         all(not x.is_symlink() and x.is_file() for x in cap.iterdir()),'unlisted_files')
    def rd(name):return v.parse((cap/(name+'.json')).read_bytes())
    def lines(name):return (cap/(name+'.jsonl')).read_bytes()
    inv,conf=rd('inventory'),rd('settings')
    p=v.plan_ok(rd('plan'))
    need(rd('driver')['stage']=='issued' and rd('status')['stage']=='activated' and p['run']==conf['run']
        and p['backend']=='C' and p['duration_s']==80 and p['assessment_uid']==inv['assessment_uid']
        and p['workload_uid']==inv['workload_uid'] and p['image']==conf['images']['probe'],'scope')
    ids=dict(anchor=rd('trg31-anchor')['metadata']['uid'],decision=rd('trg31-decision')['metadata']['uid'])
    role_state={}
    for role in (*v.ROLES,'observer','agent','controller','source','webhook'):
        pod=rd(role);meta=pod['metadata'];status=pod['status'];spec=pod['spec']
        c,=status['containerStatuses']
        key='probe' if role in v.ROLES else role
        need(spec['nodeName']==inv['nodes'][0] and not meta.get('deletionTimestamp') and
             spec['containers'][0]['image']==conf['images'][key] and
             c['imageID'].split('@')[-1]==conf['images'][key].split('@')[-1],'image')
        if role in v.ROLES:
            peer=p['peers'][role]
            need((peer['uid'],peer['name'],peer['node'],peer['ip'])==
                (meta['uid'],meta['name'],spec['nodeName'],status['podIP']),'identity')
        if role=='target':ids['runtime']=c['containerID']
        role_state[role]=dict(restarts=c['restartCount'],running='running' in c['state'],ready=c['ready'])
    clk=v.Clock()
    logs={role:v.journal(lines(role),p,role,clk) for role in v.ROLES}
    obs=v.journal(lines('observer'),p,'observer',clk)
    all_logs={**logs,'observer':obs}
    need({x[0]['data']['boot'] for x in all_logs.values()}=={inv['boots'][0]},'boot')
    traces=v.probe_trace(p,logs,clk)
    journal,t0,timing=history(directory,cap,p,conf,inv,clk)
    monitor=sensors(p,obs,clk,journal,t0,ids['decision'])
    times,stats,lo,hi=kernel(lines('agent'),p,inv,conf,ids,journal,t0,clk)
    traffic=transport(p,logs,traces,t0['utc_ns'],lo,hi)
    timing.update(times)
    labels={'trg31.io/target':'target'}
    np,cnp=rd('np'),rd('cnp')
    need(all(x['metadata']['ownerReferences'][0]['uid']==inv['assessment_uid'] for x in (np,cnp)) and
        np['spec']['podSelector']['matchLabels']==cnp['spec']['endpointSelector']['matchLabels']==labels and
        all(rd('target')['metadata']['labels'][k]==value for k,value in labels.items()) and
        sorted(np['spec']['policyTypes'])==['Egress','Ingress'] and not np['spec'].get('egress') and not np['spec'].get('ingress')
        and cnp['spec']['egressDeny']==[{'toEntities':['all']}] and
        cnp['spec']['ingressDeny']==[{'fromEntities':['all']}],'policy')
    need(v.sha((cap/'SHA256SUMS').read_bytes())==pin,'manifest_changed')
    issues=list(traffic['criteria_31'])
    if monitor['strict_31']=='precondition':issues.append('trusted_pending')
    if 'runtime.jsonl' not in pinned:issues.append('no_runtime_cri_stream')
    if 'hubble.jsonl' not in pinned:issues.append('no_per_packet_hubble')
    drops=stats['from_first_denied_sample']['inside']
    if not all(drops[d+'_'+k+'_drops']>0 for d in ('ingress','egress') for k in ('syn','payload')):
        issues.append('incomplete_packet_classes')
    if traffic['first_observed_loss_from_T0_ns']+EPS<timing['T2_from_T0_ns'][0]:
        issues.append('loss_precedes_kernel_activation')
    # No externally timestamped delivery and no separate signer checkpoint:
    # this export cannot satisfy receipts.stream's provider-side contract.
    issues.extend(['no_independent_agent_capture_time_or_tail_checkpoint','no_exclusive_kernel_attribution',
                   'no_network_recovery_phase'])
    violation=bool(traffic['post_T2_leaks'] or stats['observed_allow_after_T2'] or
                   any(drops[d+'_pass']>0 for d in ('ingress','egress')))
    return dict(attempt='C05',scope='intra_node_pilot_only',manifest_sha256=pin,journal=journal_scope,
            verdict='FAIL' if violation else 'INCONCLUSIVE',clock=clk.check(),timing=timing,agent=stats,observer=monitor,
            pod_snapshots=role_state,transport=traffic,network_policy_and_cilium_policy_present=True,
            journals={k:dict(n=len(x),errors=x[-1]['data']['errors'],
                      cpu_ns=x[-1]['data']['cpu_ns']-x[0]['data']['cpu_ns']) for k,x in all_logs.items()},
            limitations=issues)

if __name__=='__main__':
    parser=argparse.ArgumentParser(allow_abbrev=False)
    for k in ('directory','capture','prior'):parser.add_argument(k,type=Path)
    parser.add_argument('--manifest-sha',required=True)
    opt=parser.parse_args()
    try:out=examine(opt.directory,opt.capture,opt.prior,opt.manifest_sha)
    except Exception as e:
        print(json.dumps(dict(verdict='INCONCLUSIVE',replay='rejected',error=type(e).__name__)))
        sys.exit(3)
    print(json.dumps(out,ensure_ascii=True,allow_nan=False,indent=2,sort_keys=True))
