#!/usr/bin/env python3
"""P1/P4 2.2. Rejouer les seules tentatives closes et marquées replayed.

Usage : python -B export22.py ROOT DEST
ROOT est la racine privée 2.2 contenant continuation/. DEST doit être neuf.
Sorties pseudonymisées en JSON et CSV. Les horloges sont relatives à t0.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from functools import lru_cache
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import statistics
import sys

sys.dont_write_bytecode=True
CURRENT_SHA='dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b'
PRIOR_SHA='696b9df1f620e74dda8da46137b6fe91560e44a289f7c79dcfd9ac2586e2c69f'
NS=1_000_000_000
SEED=20261227
DRAWS=10000
PROFILES=('default','grace0','sigterm')
ENDPOINTS=('api_first','api_confirmed','cri_first','cri_confirmed','linux_initial','linux_global')
COHORTS={'pilot':'qualification','main':'main','supplementary':'supplementary'}
FAMILIES={
    'api_cri':[k+'_minus_'+o for k in ENDPOINTS[:4] for o in ('t0','state')],
    'extended':[k+'_minus_'+o for k in ENDPOINTS for o in ('t0','state')]+[
        'api_first_minus_cri_first','api_confirmed_minus_cri_confirmed','api_confirmed_minus_cri_first'],
    'post_sensitivity':[k+'_minus_post' for k in ENDPOINTS]}
TERMINAL={'ok','failed','censored'}


def need(ok):
    if not ok:
        raise ValueError('inconsistent or incomplete evidence')


def choice(value, options):
    need(value in options)
    return value


def scalar(value):
    need(type(value) in (float,int) and math.isfinite(value))
    return value


def diff(a,b):
    if a is None or b is None:
        return None
    need(len(a)==len(b)==2 and a[0]<=a[1] and b[0]<=b[1])
    return [scalar(a[0])-scalar(b[1]),scalar(a[1])-scalar(b[0])]


def point(value):
    return [scalar(value)]*2 if value is not None else None


def sign(v):
    return 'missing' if v is None else 'negative' if v[1]<0 else 'positive' if v[0]>0 else 'undecided'


def alias(kind,*values):
    if any(v is None for v in values):
        return None
    payload=json.dumps([kind,*values],separators=(',',':'),ensure_ascii=True).encode()
    return kind+'-'+hashlib.sha256(payload).hexdigest()[:16]


def verified_prefix(raw,prior,proof,campaign):
    """Les octets antérieurs et leurs statuts sont scellés. Ne jamais recréer leur journal."""
    need(prior and prior.endswith(b'\n') and raw.startswith(prior))
    need(proof['protocol']==PRIOR_SHA and hashlib.sha256(prior).hexdigest()==proof['journal_sha256'])
    starts,ends=set(),{}
    for line in prior.splitlines():
        r=json.loads(line)
        need(r['campaign']==campaign)
        if r['tag'] in ('start','owned','end'):
            need(r['protocol']==PRIOR_SHA)
            a=r['attempt']
            if r['tag']=='start':
                need(a not in starts)
                starts.add(a)
            if r['tag']=='end':
                need(a in starts and a not in ends)
                ends[a]=r['status']
                # Le préfixe 2.1 n'a aucun résultat P14 exportable.
                if r['plan']['exp'] in ('p1','p4'):
                    need(r['status']=='invalid')
    need(starts==set(ends) and ends==proof['attempts'])
    unfinished=not raw.endswith(b'\n')
    complete=raw[:raw.rfind(b'\n')+1] if unfinished else raw
    for line in complete[len(prior):].splitlines():
        r=json.loads(line)
        need(r['campaign']==campaign)
        if r['tag'] in ('start','owned','end','replayed'):
            need(r['attempt'] not in starts)
        if r['tag'] in ('start','owned','end'):
            need(r['protocol']==CURRENT_SHA)
    return complete,unfinished


def snapshot22(root,cfg,lab):
    proof_file=root/'plans/lineage-2.1.json'
    protocol_file=root/'plans/protocol-2.1.yaml'
    need(hashlib.sha256(proof_file.read_bytes()).hexdigest()==cfg['support']['plans/lineage-2.1.json'])
    need(hashlib.sha256(protocol_file.read_bytes()).hexdigest()==cfg['previous_protocol_sha256']==PRIOR_SHA)
    proof=json.loads(proof_file.read_bytes())
    need(lab.J.resolve()==lab.J and lab.J.is_file())
    raw=lab.J.read_bytes()
    sealed=lab.prefix()
    complete,unfinished=verified_prefix(raw,sealed,proof,cfg['campaign'])
    lab.assert_journal(complete)
    reg=[json.loads(line) for line in complete.splitlines()]
    history=proof['attempts']
    lineage=dict(protocol_sha256=CURRENT_SHA,prior_protocol_sha256=PRIOR_SHA,
                 prior_journal_sha256=proof['journal_sha256'],
                 prior_total=len(history),prior_p14_invalid=sum(
                    r['tag']=='end' and r['attempt'] in history and r['plan']['exp'] in ('p1','p4')
                    and r['status']=='invalid' for r in reg),prefix_byte_identical=True)
    return reg,unfinished,history,lineage


def select(reg,plans,protocol,campaign,prior_status=None):
    """Sélection stricte, sans lecture des dossiers en cours ou seulement terminés."""
    prior_status=prior_status or {}
    starts,ends,markers={}, {}, set()
    previous={}
    counts=Counter()
    for r in reg:
        tag=r['tag']
        if tag not in ('start','end','replayed'):
            continue
        a=r['attempt']
        if tag=='replayed':
            if a not in starts:
                continue
            need(a in ends and ends[a]['status'] in TERMINAL and a not in markers)
            need(all(r[k]==ends[a][k] for k in ('campaign','stage','trial','lane')))
            markers.add(a)
            continue
        if r['plan']['exp'] not in ('p1','p4'):
            continue
        key=(r['stage'],r['trial'])
        pin=PRIOR_SHA if a in prior_status else protocol
        need(r['campaign']==campaign and r['lane']=='kindnet' and r['protocol']==pin
             and r['stage'] in COHORTS and key in plans and r['plan']==plans[key]
             and re.fullmatch(re.escape('-'.join(key))+r'-[a-f0-9]{12}',a)
             and r['namespace']=='trg-'+a.rsplit('-',1)[-1])
        if tag=='start':
            prior=previous.get(key)
            need(a not in starts and r['retry_of']==prior and
                 (not prior or prior in ends and ends[prior]['status']=='invalid'))
            starts[a]=r
            previous[key]=a
        else:
            need(a in starts and a not in ends and r['status'] in TERMINAL|{'invalid'}
                 and all(r[k]==starts[a][k] for k in
                         ('campaign','stage','trial','protocol','namespace','lane','plan')))
            ends[a]=r
    retained=[]
    for a,r in starts.items():
        outcome=('in_progress' if a not in ends else 'invalid' if ends[a]['status']=='invalid'
                 else 'awaiting_replayed' if a not in markers else 'retained')
        if a in prior_status:
            need(outcome=='invalid' and prior_status[a]=='invalid')
            counts['invalid_prior']+=1
            continue
        counts[outcome]+=1
        if outcome=='retained':
            retained.append((ends[a],r.get('retry_of')))
    return retained,dict(counts)


def endpoints(row,post):
    obs=row['observers']
    times=row['timing_ns']
    ref={'t0':times['t0'],'state':times['t_state'],'post':post}
    pts={v+'_'+q:obs[v][q] for v in ('api','cri') for q in ('first','confirmed')}
    pts.update(linux_initial=obs['initial_stop']['cessation'],linux_global=row['global_stop']['cessation'])
    values={k+'_minus_'+o:diff(v,t) for k,v in pts.items() for o,t in ref.items()}
    for a,b in (('api_first','cri_first'),('api_confirmed','cri_confirmed'),('api_confirmed','cri_first')):
        values[a+'_minus_'+b]=diff(pts[a],pts[b])
    return values


def group_id(stage,plan):
    return COHORTS[stage]+('_long' if plan['exp']=='p1' else '_short')


def point_fields(record,relative,token):
    if not record:
        return None
    return dict(event=token(record['event']),state=choice(record['state'],('UNKNOWN','ABSENT','PRESENT')),
                bounds_ns=relative(record['bounds_ns']),
                active_count=None if record['active'] is None else len(record['active']))


def extract(end,retry,row,post):
    plan=end['plan']
    group=group_id(end['stage'],plan)
    aid=alias('a',end['attempt'])
    need(row['status']==end['status'] and row['attempt']==end['attempt']
         and row['validation']['matched'] and row['namespace']==end['namespace']
         and row['profile']==plan['profile'] and row['block']==plan['block'])
    profile=choice(row['profile'],PROFILES)
    label=dict(attempt=aid,version='2.2-kind',group=group,block=scalar(row['block']),profile=profile,
               retry_of=alias('a',retry))
    data=dict(label,status=choice(row['status'],TERMINAL),series=choice(row['series'],
        ('pilot','continuation','additional','sensitivity')))
    follow=row['followup']
    contract=follow['contract']
    need(contract==dict(original_s=60 if row['long'] else 1,extra_s=10,limit_after_original_s=30,
        before_reference_s=90,cadence_ns=250000000,max_gap_ns=750000000,stable_ns=NS,version=2))
    t=row['timing_ns']
    t0=t['t0']
    need(post[0]<=t0[0]<=t0[1]<=post[1]+999)
    def rel(v):
        return diff(v,t0)
    def ev(v):
        return alias('e',aid,v)
    def cid(v):
        return alias('c',aid,v)
    def uid(v):
        return alias('u',aid,v)
    def pid(item):
        return alias('p',aid,item['host'],item['cid'],item['pid'],item['start_ticks'])
    def endpoint(p):
        return point_fields(p,rel,ev)
    names=sorted(row['witnesses'])
    need(len(names)==2)
    workers={h:'worker'+str(i+1) for i,h in enumerate(names)}
    def key_name(k):
        probe,node=k.split('/',1)
        need(probe in ('api','cri','linux'))
        return 'api' if probe=='api' else probe+'_'+workers[node]
    host=lambda h:workers[h] if h in workers else 'manager'
    link=t.get('status_link')
    attributed=link is not None
    need(row['validation']['status_put_unique']==attributed)
    data.update(post_ns=rel(post),t0_width_ns=t0[1]-t0[0],controller_get_ns=rel(t['controller_get']),
        availability_ns=rel(t['availability']),decision_ns=rel(t['decision']),state_ns=rel(t['t_state']),
        state_outer_ns=rel(t['state_outer_interval']),patch_ns=[rel(b) for b in row['validation']['patch_bounds_ns']],
        evictions_ns=[rel(b) for b in row['validation']['eviction_bounds_ns']],
        state_evidence='attributed_put' if attributed else 'get_bounds' if t['t_state'] else 'missing',
        status_candidates=len(row['validation']['status_candidates_ns']),
        write_ns=rel(link['write_utc_ns']) if attributed else None,
        reconcile=alias('r',aid,link['reconcile_id']) if attributed else None,
        state_uid=uid(link['uid']) if attributed else None,
        request_rv=alias('v',aid,link['request_rv']) if attributed else None,
        response_rv=alias('v',aid,link['response_rv']) if attributed else None,
        status_http=scalar(link['status_http']) if attributed else None,
        prior_conflict=bool(link['retry_after_conflict']) if attributed else None,
        patch_in_reconcile=len(link['action_sequences']['patch']) if attributed else None,
        evictions_in_reconcile=len(link['action_sequences']['evict']) if attributed else None,
        control_seconds=scalar(row['control']['duration_s']),signed_reads=scalar(row['evidence']['reads']),
        unknown_reads=scalar(row['evidence']['failed_reads']),witness_count=len(names),
        witness_lifetimes_ns={workers[h]:[scalar(x) for x in v['observed_lifetime_ns']]
                              for h,v in row['witnesses'].items()})
    obs=row['observers']
    legacy=follow['legacy']
    data.update(original_s=contract['original_s'],extra_s=10,reference_ns=rel(follow['reference_ns']),
        initial_target_ns=rel(point(legacy['target_ns'])),required_ns=rel(point(follow['required_ns'])),
        cap_ns=rel(point(follow['cap_ns'])),legacy_covered=bool(legacy['covered']),
        covered=bool(follow['covered']),censored=bool(follow['censored']),rearmed=bool(follow['rearmed']),
        reason='covered' if follow['covered'] else 'cap' if follow['reference'] else 'reference_timeout',
        manager_elapsed_s=scalar(row['follow_s']),unbound=len(follow['unbound']),
        replacement_uids=len(obs['replacement_uids']),replacement_cids=len(obs['replacement_cids']),
        reappeared=bool(obs['reappeared']),post_stop_nonabsence=len(row['post_stop_activity']),
        global_stop_confirmed=row['global_stop']['cessation'] is not None,
        measurements_ns=endpoints(row,post))
    streams=[]
    histories=[]
    for key,sample in sorted(follow['streams'].items()):
        view=key_name(key)
        snap=legacy['streams'][key]
        last=sample['last']
        last_bounds=last['bounds_ns']
        ref_event=(follow['reference'] or {}).get(key)
        streams.append(dict(label,stream=view,reference_event=ev(ref_event),
            legacy_before=endpoint(snap['before']),legacy_reached=endpoint(snap['reached']),
            last_positive=endpoint(sample['last_positive']),first=endpoint(sample['first']),
            confirmation=endpoint(sample['confirmation']),last=endpoint(last),met=bool(sample['met']),
            samples=scalar(sample['n']),gaps=len(sample['gaps']),invalid=len(sample['invalid']),
            returns=len(sample['returns']),return_events=[ev(x) for x in sample['returns']],
            period_median_ns=scalar(sample['median_period_ns']) if sample['median_period_ns'] is not None else None,
            period_max_ns=scalar(sample['max_period_ns']) if sample['max_period_ns'] is not None else None,
            margin_ns=last_bounds[0]-follow['required_ns'] if last_bounds and follow['required_ns'] else None,
            observed_after_reference_ns=diff(last_bounds,follow['reference_ns'])))
        for run in row['streams_at_stop'][key]:
            histories.append(dict(label,stream=view,state=choice(run['state'],('ABSENT','PRESENT','UNKNOWN')),
                count=scalar(run['count']),first=ev(run['first']),last=ev(run['last']),
                gap_before=bool(run['gap_before']),first_ns=rel(run['first_ns']),last_ns=rel(run['last_ns']),
                active=None if run['active'] is None else [[uid(u),cid(c)] for u,c in run['active']]))
    need(len(streams)==5)
    data['returns_after_absence']=sum(s['returns'] for s in streams)
    data['last_coverage_count']=sum(s['met'] for s in streams)
    durations=[s['observed_after_reference_ns'] for s in streams]
    data['all_flows_after_reference_ns']=[min(v) for v in zip(*durations)] if all(durations) else None
    binds=row['bindings']
    process=[]
    for item in row['processes']:
        binding=binds[item['cid']]
        need(item['uid']==binding['uid'] and item['host']==binding['host'])
        process.append(dict(label,process=pid(item),worker=host(item['host']),initial=bool(binding['initial']),
            uid=uid(item['uid']),cid=cid(item['cid']),group_token=alias('g',aid,item['cgroup'],item['inode']),
            role=choice(item['role'],('pid1','member','descendant')),observations=scalar(item['observations']),
            first=ev(item['first']),last=ev(item['last']),next_absence=ev(item['after']),
            last_presence_ns=rel(item['last_presence_ns']),exit_ns=rel(item['exit_ns']),
            possibly_last=bool(item['possibly_last'])))
    for view in ('api','cri'):
        ref=obs[view]['confirmed']
        proven=[]
        for initial,part in ((True,'initial'),(False,'replacement')):
            candidates=[v for v in row['processes'] if binds[v['cid']]['initial'] is initial]
            last=max(candidates,key=lambda v:v['last_presence_ns'][0],default=None)
            interval=diff(last['last_presence_ns'],ref) if last else None
            if interval and interval[0]>0:
                proven.append(part)
            data[view+'_'+part+'_witness']=pid(last) if last else None
            data[view+'_'+part+'_last_minus_confirmation_ns']=interval
        data[view+'_later_group']=('unavailable' if ref is None else 'both' if len(proven)==2
                                   else proven[0] if proven else 'no_proof')
    episodes=[]
    for e in row['episodes']:
        measured=e['duration_ns']
        episodes.append(dict(label,probe=choice(e['probe'],('api','cri','linux')),host=host(e['host']),
            uid=uid(e['uid']),cid=cid(e['cid']),episode=scalar(e['episode']),initial=bool(e['initial']),
            replacement=bool(e['new_cid']),return_episode=bool(e['new_cid'] or e['episode']>1),
            first=ev(e['first']),last=ev(e['last']),previous_absent=ev(e['previous_absent']),
            first_absent=ev(e['first_absent']),confirmation=ev(e['confirmation']),
            first_observed_ns=rel(e['first_observed_ns']),last_observed_ns=rel(e['last_observed_ns']),
            onset_ns=rel(e['appearance_ns']) if e['start_bounded'] else None,
            end_ns=rel(e['cessation_ns']),duration_ns=[scalar(v) for v in measured] if measured else None,
            minimum_observed_span_ns=scalar(e['minimum_observed_span_ns']),
            final=bool(e['final_episode']),right_censored=bool(e['censored'])))
    return dict(trial=data,streams=streams,history=histories,processes=process,episodes=episodes)


@lru_cache(maxsize=24)
def sample_indices(n,draws):
    rng=random.Random(SEED)
    return [rng.choices(range(n),k=n) for _ in range(draws)]


def percentile(values,q):
    p=q*(len(values)-1)
    i=int(p)
    return values[i]+(values[min(i+1,len(values)-1)]-values[i])*(p-i)


def infer(values,draws=DRAWS):
    observed=[v for v in values if v is not None]
    count=Counter(sign(v) for v in values)
    n=len(observed)
    med=ci=prob=None
    if n:
        med=[statistics.median(c)/NS for c in zip(*observed)]
        k=min(n//2,n-max(count['positive'],count['negative']))
        prob=min(1.,2*sum(math.comb(n,i) for i in range(k+1))/2**n)
    if n>=2:
        sims=[sorted(statistics.median(col[i] for i in selection)
                     for selection in sample_indices(n,draws)) for col in zip(*observed)]
        ci=[percentile(sims[0],.025)/NS,percentile(sims[1],.975)/NS]
    return dict(blocks=len(values),n=n,missing=count['missing'],positive=count['positive'],
                negative=count['negative'],undecided=count['undecided'],median_s=med,
                ci95_s=ci,conservative_p=prob)


def holm(rows):
    maximum=0
    for rank,row in enumerate(sorted(rows,key=lambda x:x['conservative_p'] if x['n'] else 1)):
        if not row['n']:
            row['holm_p']=None
            continue
        maximum=max(maximum,min(1.,(len(rows)-rank)*row['conservative_p']))
        row['holm_p']=maximum


def triplets(records,draws=DRAWS):
    groups=defaultdict(dict)
    for r in records:
        if r['group'] not in ('main_short','supplementary_short'):
            continue
        key=(r['group'],r['block'])
        need(r['profile'] not in groups[key])
        groups[key][r['profile']]=r
    panels=[]
    tests=[]
    for (group,block),profiles in sorted(groups.items()):
        complete=set(profiles)==set(PROFILES)
        retry=any(v['retry_of'] for v in profiles.values())
        a,b=profiles.get('grace0'),profiles.get('sigterm')
        effects={}
        if complete:
            for k,v in a['measurements_ns'].items():
                val=diff(v,b['measurements_ns'][k])
                effects[k]=dict(bounds_ns=val,sign=sign(val))
        panels.append(dict(group=group,block=block,complete=complete,recovered=retry,
            observed_order=list(profiles),attempts={k:r['attempt'] for k,r in profiles.items()},
            missing=[p for p in PROFILES if p not in profiles],effects=effects))
    for group in ('main_short','supplementary_short'):
        blocks=[r for r in panels if r['group']==group and r['complete']]
        for cohort in ('first','including_recovered'):
            kept=[r for r in blocks if cohort!='first' or not r['recovered']]
            if not kept or (cohort=='including_recovered' and not any(r['recovered'] for r in kept)):
                continue
            for family,metrics in FAMILIES.items():
                family_rows=[]
                for name in metrics:
                    values=[r['effects'][name]['bounds_ns'] for r in kept]
                    family_rows.append(dict(group=group,cohort=cohort,family=family,metric=name,
                                            **infer(values,draws)))
                holm(family_rows)
                tests.extend(family_rows)
    return panels,tests


def aggregate(rows):
    return dict(n=len(rows),outcomes=dict(Counter(r['status'] for r in rows)),
        first_attempts=sum(r['retry_of'] is None for r in rows),
        original_covered=sum(r['legacy_covered'] for r in rows),covered=sum(r['covered'] for r in rows),
        censored=sum(r['censored'] for r in rows),rearmed=sum(r['rearmed'] for r in rows),
        replacement_trials=sum(r['replacement_cids']>0 for r in rows),
        negative_then_positive_trials=sum(r['returns_after_absence']>0 for r in rows),
        global_confirmed=sum(r['global_stop_confirmed'] for r in rows),
        status_evidence=dict(Counter(r['state_evidence'] for r in rows)),
        api_later=dict(Counter(r['api_later_group'] for r in rows)),
        cri_later=dict(Counter(r['cri_later_group'] for r in rows)))


def produce(retained,fetch,counts,unfinished,draws=DRAWS):
    out={name:[] for name in ('trials','qualifications','streams','history','episodes','processes')}
    all_trials=[]
    for end,retry in retained:
        row,post=fetch(end)
        observed=extract(end,retry,row,post)
        trial=observed.pop('trial')
        all_trials.append(trial)
        out['qualifications' if end['stage']=='pilot' else 'trials'].append(trial)
        for k,items in observed.items():
            out[k].extend(items)
    out['triplets'],out['signs']=triplets(out['trials'],draws)
    groups=sorted(set(r['group'] for r in all_trials))
    out['summary']=dict(protocol='2.2-kind',selection='terminal_end_and_replayed_then_offline_replay',
            units='relative_ns_unless_s',tail_partial_line_ignored=unfinished,attempts=counts,
            trials=len(out['trials']),qualifications=len(out['qualifications']),
            groups={g:aggregate([r for r in all_trials if r['group']==g]) for g in groups},
            complete_triplets=dict(Counter(r['group'] for r in out['triplets'] if r['complete'])),
            bootstrap=dict(seed=SEED,draws=draws,unit='complete_observed_block',confidence=.95),
            contrasts='grace0_minus_sigterm',holm_families={g:len(v) for g,v in FAMILIES.items()})
    return out


def checksafe(value):
    """N'accepter que les champs composés par les projections, sans identifiants bruts."""
    if isinstance(value,dict):
        for k,v in value.items():
            checksafe(k)
            checksafe(v)
    elif isinstance(value,list):
        for item in value:
            checksafe(item)
    elif isinstance(value,str):
        need(re.fullmatch('[a-zA-Z0-9_.-]{1,70}',value) and not value.startswith(('-', '.', '=')))
    elif value is not None and type(value) is not bool:
        scalar(value)


def save(result,dest):
    checksafe(result)
    need(not dest.exists() and not dest.is_symlink() and dest.parent.is_dir())
    dest.mkdir(mode=0o700,exist_ok=False)
    for name,value in result.items():
        with (dest/(name+'.json')).open('x',encoding='utf-8') as f:
            json.dump(value,f,ensure_ascii=False,allow_nan=False,indent=2)
            f.write('\n')
        if not isinstance(value,list) or not value:
            continue
        with (dest/(name+'.csv')).open('x',encoding='utf-8',newline='') as f:
            writer=csv.DictWriter(f,fieldnames=list(dict.fromkeys(k for row in value for k in row)))
            writer.writeheader()
            for row in value:
                writer.writerow({k:json.dumps(v,separators=(',',':'),allow_nan=False)
                                    if isinstance(v,(dict,list)) else v for k,v in row.items()})


def offline_only(event,args):
    if event in ('socket.connect','socket.bind','socket.getaddrinfo','subprocess.Popen',
                 'os.system','os.exec','os.posix_spawn'):
        raise RuntimeError('external operation prohibited')


def run(root,dest):
    os.umask(0o077)
    sys.addaudithook(offline_only)
    source=root/'continuation'
    proto_file=root/'protocol.yaml'
    protocol=hashlib.sha256(proto_file.read_bytes()).hexdigest()
    need(protocol==CURRENT_SHA==(root.parents[1]/'inventory/protocol-2.2.sha256').read_text().strip())
    cfg=json.loads(proto_file.read_bytes())
    need(cfg['version']=='2.2-kind' and cfg['stage']=='frozen' and root.name==cfg['campaign'])
    for k,digest in cfg['inputs'].items():
        if k.startswith(('src/','work/')) and k.endswith('.py'):
            path=source/k
            need(path.resolve()==path and path.is_relative_to(source)
                 and hashlib.sha256(path.read_bytes()).hexdigest()==digest)
    sys.path[:0]=[str(source),str(root/'runtime/deps')]
    from src import lab,runner,p14_replay
    need(lab.ROOT==source)
    lab.verify_inputs()
    plans={(stage,r['id']):r for stage,units in [('pilot',runner.pilots()),('main',cfg['main']),
                 ('supplementary',cfg['supplementary'])] for r in units if r['exp'] in ('p1','p4')}
    reg,unfinished,prior_status,lineage=snapshot22(root,cfg,lab)
    runner.validate(reg)
    retained,counts=select(reg,plans,protocol,cfg['campaign'],prior_status)
    def fetch(end):
        # Le rejeu validé compare signature, fichiers de résultat et résumé. Aucun lancement.
        row=runner.replay(end)
        scope='pilots' if end['stage']=='pilot' else 'raw'
        path=source/scope/end['attempt']/'raw.jsonl'
        revoke=[r for r in p14_replay.events(path) if r['probe']=='revoke']
        need(len(revoke)==1 and revoke[0]['attempt']==end['attempt'])
        return row,[revoke[0][k+'_utc_ns'] for k in ('start','end')]
    result=produce(retained,fetch,counts,unfinished)
    result['summary']['lineage']=lineage
    save(result,dest)
    return result['summary']


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ROOT',type=Path)
    parser.add_argument('DEST',type=Path)
    args=parser.parse_args()
    try:
        summary=run(args.ROOT.resolve(strict=True),args.DEST.absolute())
    except Exception as exc:
        print('Export refusé. Vérifier la référence, les journaux et la destination. '+type(exc).__name__,
              file=sys.stderr)
        return 2
    print(json.dumps(summary,ensure_ascii=False,allow_nan=False))
    return 0


if __name__=='__main__':
    raise SystemExit(main())
