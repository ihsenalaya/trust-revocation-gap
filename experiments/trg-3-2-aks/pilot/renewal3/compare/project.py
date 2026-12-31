"""Recheck one private signed acquisition, then release allowlisted aggregates only."""
import argparse
import base64
import re
from collections import defaultdict
from pathlib import Path
import sys
import json

HERE=Path(__file__).resolve().parent
PILOT=HERE.parents[1]
sys.path.insert(0,str(HERE))
import compare as cmp
import detail
from compare import need, digest, FLOWS, NS, EPS, STEP, selection, encode


def private(d,n,copies,prefix,receipt):
    need(receipt==('replayed120.json' if n<11 else 'replayed-live.json'),'receipt name')
    need(d.name==f'trg32-pilot-c-{n:02d}-run' and not d.is_symlink(),'run identity')
    need(copies[0]==copies[1]==digest((d/'reassembled/capture.tgz').read_bytes()) and
         prefix[0]==prefix[1]==digest((d/'prefix.json').read_bytes()),'unverified copies')
    sys.path.insert(0,str(PILOT/'renewal120'))
    import public
    if n<11:
        node,rec=public.checked(d,copies,prefix)
        need(node==cmp.NODE[n],'node')
        for k,b in public.table(node,rec,prefix[0]).items():
            need(b==(PILOT/'renewal120/published'/node/k).read_bytes(),'previous publication')
    else:
        sys.path.insert(0,str(PILOT/'live120'))
        import replay_live
        rec=replay_live.verify(d,copies,prefix)
    saved=d/receipt
    need(saved.is_file() and not saved.is_symlink() and saved.stat().st_size<=32*1024*1024,'local receipt')
    need(public.packed(json.loads(saved.read_text('utf-8-sig'),object_pairs_hook=cmp.unique))==
         public.packed(rec),'nonreproducible receipt')
    need(rec['verified_archive'] is True and rec['selected_worker']==int(cmp.NODE[n]=='B') and
         rec['archive_sha256']==copies[0] and rec['transport']['timing_guard_ns']==EPS,'receipt scope')
    return rec,digest(public.packed(rec))


def logs(cap,name):
    for line in (cap/(name+'.jsonl')).read_bytes().splitlines():
        if line.startswith(b'{'):
            yield json.loads(line)


def traffic(cap,duration,origin):
    packs=defaultdict(dict)
    for role in ['client','target','witness']:
        for e in logs(cap,role):
            k,d=e['kind'],e['data']
            if k not in ('attempt','sent','received','reply','result'):continue
            m=d['message']
            flow='_'.join((m['src'],m['dst'],m['mode']))
            need(flow in FLOWS and role==e['role']==m['dst' if k=='received' else 'src'],'unverified role')
            pack=packs[flow,m['seq']]
            need(pack.setdefault('m',m)==m and k not in pack,'duplicate')
            pack[k]=d
    need(len(packs)==duration*4*8,'partial')
    streams={}
    for flow in FLOWS:
        rows=[]
        for i in range(4*duration):
            p=packs[flow,i]
            a=p['attempt']
            need(a['due']==packs[flow,0]['attempt']['due']+STEP*i and
                 0<=a['begin']['lo']-a['due']<=50_000_000 and
                 abs(a['begin']['utc']-origin-STEP*i)<=50_000_000,'schedule')
            rows.append(dict(seq=i,start=a['begin']['utc']-origin,end=p['result']['when']['utc']-origin,
                        ok=p['result']['outcome']=='ok',late=p['result']['outcome']!='ok' and 'reply' in p,
                        state=p['result']['stage']+'_'+p['result']['outcome'],
                        sent='sent' in p,received='received' in p))
        streams[flow]=rows
    return streams


def stats(rows):
    flags=[not r['ok'] for r in rows]
    return dict(n=len(rows),failed=sum(flags),
        outages=sum(v and (j==0 or not flags[j-1]) for j,v in enumerate(flags)),
        right_censored=int(bool(flags) and flags[-1]),late=sum(r['late'] for r in rows),
        received=sum(r['received'] for r in rows),sent=sum(r['sent'] for r in rows))


def project(d,n,copies,prefix,receipt):
    r,pin=private(d,n,copies,prefix,receipt)
    cap=d/'reassembled/capture'
    duration=192 if n<11 else 216
    plan=json.loads((cap/'plan.json').read_bytes())
    origin=plan['start_ns']
    need(duration==plan['duration_s'],'window')
    streams=traffic(cap,duration,origin)
    t,a,tr,j=(r[k] for k in ('timing','agent','transport','journal'))
    stop=t['T0_since_origin_ns']
    label=f'C{n:02d}'
    later=n>=11
    live=r.get('live120')
    diag=a['read32' if later else 'renewal2']
    window0=0
    opened=None
    markers=[]
    if later:
        need(live['intervals_ns_from_plan']['final']==stop,'final')
        window0=live['intervals_ns_from_plan']['restored']
        for k in ('initial','restored','final'):
            v=live['source']['restore' if k=='restored' else k]
            x=live['signed_transitions'][k]
            lo,hi=x['activation_from_origin_ns'] if x else (None,None)
            if k=='restored':opened=hi
            markers.append(dict(run=label,phase=k,issued_ns=v['issued'],source_ns=v['committed'],
                decision_ns=v['decided'],cas_lo_ns=v['persisted'][0],cas_hi_ns=v['persisted'][1],
                activation_lo_ns=lo,activation_hi_ns=hi,
                T2_lo_ns=x['T2_ns'][0] if x else None,T2_hi_ns=x['T2_ns'][1] if x else None))
    agent=[json.loads(base64.b64decode(e['payload'],validate=True)) for e in logs(cap,'agent')]
    commits=[e for e in logs(cap,'controller') if e['event']=='trg32_journal_commit']
    need(len(agent)==a['signed_records'] and len(commits)==j['commits'],'event totals')
    known={e['generation']:e for e in commits}
    def renew(low,high):
        ev=[x for x in agent if low+EPS<x['utc_ns']-origin<high-EPS]
        auth=[z for z in commits if z['pre'][1]-origin>low+EPS and z['post'][1]-origin<high-EPS
              and json.loads(z['data']['record'])['State']=='TRUSTED']
        return dict(samples=len(ev),pending=len(set(x['generation'] for x in ev if x['pending'])),
            unavailable=sum(x['reason']=='decision_unavailable' for x in ev),
            expired=sum(x['expired'] for x in ev),
            lagged=sum(x['allow'] and x['generation']+1 in known and
                  known[x['generation']+1]['post'][2]<x['mono_lo_ns'] for x in ev),
            trusted_commits=len(auth))
    raw=renew(window0,stop)
    diagnostic=[]
    if later:
        y=live['renewal']
        need((raw['samples'],raw['expired'],raw['pending'],raw['unavailable'],raw['lagged'])==
             (y['observations'],y['expired'],len(y['pending_generations']),y['unavailable'],len(y['delayed_allow_samples'])),'renewal observations')
        episodes=a['channel_mixed']
        need(all(z['branch']=='unobservable_same_signed_stage' for z in episodes),'unknown signature stage')
        previous={z['seq']:z for z in agent}
        for phase,low,high in [('full',None,None),('decision',window0,stop)]:
            batch=[z for z in agent if low is None or low+EPS<z['utc_ns']-origin<high-EPS]
            failures=[z for z in batch if z['reason']=='decision_unavailable']
            reasons={'all'}|{e['read32']['stage'] for e in failures}
            for why in sorted(reasons):
                need(re.fullmatch('[a-z_]{1,48}',why) is not None,'stage')
                selected=[e for e in failures if why=='all' or e['read32']['stage']==why]
                following=[previous[e['seq']+1] for e in selected if
                   previous.get(e['seq']+1,{}).get('read32',{}).get('retry_of')==e['seq']]
                diagnostic.append(dict(run=label,phase=phase,stage=why,samples=len(batch),failures=len(selected),
                    followed_by_retry=len(following),retry_allowed=sum(x['allow'] for x in following)))
        need(len(episodes)==sum(1 for z in agent if z.get('read32',{}).get('stage')=='channel_mixed'),'mixed')
    start_slot=selection(stop)
    stable=all(len(rows[start_slot:start_slot+480])==480 and
             all((not later or opened is not None and row['start']>opened+EPS) and
                 row['start']>=0 and row['end']<stop-EPS for row in rows[start_slot:start_slot+480])
             for rows in streams.values())
    common=renew(stop-121*NS,stop-NS) if stable else {k:None for k in raw}
    main=dict(run=label,node=cmp.NODE[n],variant='R3' if later else 'R2',source_sha256=copies[0],
        prefix_sha256=prefix[0],receipt_sha256=pin,duration_s=duration,decision_ns=stop,start_window_ns=window0,
        activation_ns=opened,matched_first_slot=start_slot,matched=int(stable),
        confidence_120s=int(live['at_least_120s_by_stream'] if later else r['renewal120']['at_least_120s_by_stream']),
        continuity=live['continuity'] if later else cmp.prior(n)[0]['availability'],verdict=r['verdict'],
        prior_generation=j['initial_generation'],final_generation=j['final_generation'],
        clock_span_ns=r['clock']['offset_span_ns'],guard_ns=EPS,
        T1_lo_ns=t['T1_from_T0_ns'][0],T1_hi_ns=t['T1_from_T0_ns'][1],
        T2_lo_ns=t['T2_from_T0_ns'][0],T2_hi_ns=t['T2_from_T0_ns'][1],
        T3_ns=tr['T3_after_T2_from_T0_ns'],T4_ns=tr['T4_common_start_from_T0_ns'],
        T4_confirm_ns=tr['T4_common_confirmation_from_T0_ns'],
        full_retries=diag['retries_observed'],full_retries_authorized=diag['granted_newer'],
        full_agent_samples=a['signed_records'],full_gaps=a['gaps_over_1500ms'],
        allow_after_T2=a['observed_allow_after_T2'],leaks=len(tr['post_T2_leaks']),
        **raw,**{'matched_'+k:v for k,v in common.items()})
    states=[]
    phases=[]
    recovery=[]
    bins=[]
    for flow,rows in streams.items():
        native=tr['flows'][flow]
        subsets={'full':rows,'decision':[v for v in rows if (not later or v['start']>window0+EPS) and v['end']<stop-EPS]}
        if later:
            signed=markers[1]['cas_hi_ns']
            temp=markers[0]['activation_hi_ns']
            subsets['before']=[v for v in rows if v['end']<markers[0]['decision_ns']-EPS]
            if temp is not None and temp+EPS<window0:
                subsets['denial']=[v for v in rows if v['start']>temp+EPS and v['end']<window0-EPS]
            subsets['commit']=[v for v in rows if v['start']>signed+EPS and v['end']<stop-EPS]
            if opened is not None and opened+EPS<stop:
                subsets['active']=[v for v in rows if v['start']>opened+EPS and v['end']<stop-EPS]
            summary=live['streams'][flow]
            lost=summary['stable_closed_from_first_ns']
            recovery.append(dict(run=label,flow=flow,span_ns=summary['span_ns'],
                stable_begin_ns=lost[0] if lost else None,stable_end_ns=lost[1] if lost else None,
                received_in_denial=summary['received_in_denial'],
                deferred=summary['received_deferred'],deferred_acked=summary['deferred_acked'],
                first_ok_from_decision_ns=summary['first_success_from_restore_ns'],
                first_post_activation_ok_from_decision_ns=summary['first_success_after_map_from_restore_ns']))
        if stable:
            subsets['matched']=rows[start_slot:start_slot+480]
            for i in range(0,480,4):
                segment=subsets['matched'][i:i+4]
                bins.append(dict(run=label,flow=flow,second=i//4,failed=sum(not x['ok'] for x in segment)))
        for phase,subset in subsets.items():
            ob=stats(subset)
            if later and phase!='matched':
                y=live['streams'][flow][dict(full='all',before='before_first',denial='first_closed',decision='from_restored_decision',
                 commit='from_restored_signed_commit',active='from_restored_activation')[phase]]
                need(all(ob[k]==y[k] for k in ['n','failed','received','sent','late']),'counter mismatch')
            if phase=='full':
                need(ob['n']==native['total']['n'] and ob['failed']==ob['n']-native['total']['ok'],'total')
            if phase=='decision':
                y=live['streams'][flow] if later else r['renewal120']['streams'][flow]
                need(ob['outages']==len(y['interruption_episodes' if later else 'episodes']),'episode mismatch')
            phases.append(dict(run=label,flow=flow,phase=phase,**ob))
            counts=detail.Counter(v['state'] for v in subset)
            need(not any(v['state']=='closed_closed' and (v['sent'] or v['received']) for v in subset),'sent while closed')
            states.append(detail.outcomes(label,flow,phase,counts))
        x=native['post']
        states.append(detail.outcomes(label,flow,'post_T2',x['outcomes']))
        phases.append(dict(run=label,flow=flow,phase='post_T2',n=x['n'],failed=x['n']-x['ok'],
                         outages=None,right_censored=None,late=None,received=x['received'],sent=x['sent']))
    supplement={'outcomes.csv':encode(states),'closures.csv':encode(detail.closures(label,logs,cap,origin)),
                'generations.csv':encode(detail.generations(main,r,agent,known,origin))}
    need(digest((d/'reassembled/capture.tgz').read_bytes())==copies[0],'archive changed')
    return {f'{k}.csv':encode(v) for k,v in [('summary',[main]),('flows',phases),('blocks',bins),
            ('milestones',markers),('recovery',recovery),('diagnostic',diagnostic)] if v},supplement


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--copies',nargs=2)
    parser.add_argument('--prefix',nargs=2)
    parser.add_argument('--receipt')
    args=parser.parse_args()
    d=args.directory
    n,=[n for n in cmp.NODE if d.name==f'trg32-pilot-c-{n:02d}-run']
    if n<11 and not (args.prefix or args.copies):
        p=cmp.prior(n)[0]
        args.copies=[p['source_sha256'],digest((d/'reassembled/capture.tgz').read_bytes())]
        args.prefix=[p['prefix_sha256'],digest((d/'prefix.json').read_bytes())]
    need(args.copies and args.prefix,'supply both independently read digests')
    entries,details=project(d,n,args.copies,args.prefix,args.receipt or ('replayed-live.json' if n>=11 else 'replayed120.json'))
    stats=detail.validate(cmp.validate(n,entries),details)
    cmp.seal(HERE/f'C{n:02d}',entries)
    cmp.seal(HERE/f'D{n:02d}',details)
    print(stats[0])
    print(f'C{n:02d} verified',digest(cmp.manifest(entries)))


if __name__=='__main__':
    main()
