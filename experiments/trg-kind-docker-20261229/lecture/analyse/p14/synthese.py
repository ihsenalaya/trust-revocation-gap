#!/usr/bin/env python3
"""Synthèse hors ligne P1/P4 de deux éditions kind. Aucun import de l'instrument."""
import argparse
import csv
import hashlib
import json
import math
import random
import re
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
from statistics import median

NS = 10**9
SEED = 20261227
DRAWS = 10000
SHA22 = 'dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b'
PROFILES = ('default','grace0','sigterm')
END = ('api_first','api_confirmed','cri_first','cri_confirmed','linux_initial','linux_global')
CROSS = ('api_first_minus_cri_first','api_confirmed_minus_cri_confirmed','api_confirmed_minus_cri_first')
ORDER = tuple(v+'_confirmed_minus_linux_'+p for v in ('api','cri') for p in ('initial','global'))
SELECT = {2,3,5,7,8,10,11,12,13,15}
STREAM = {'api','cri_worker1','cri_worker2','linux_worker1','linux_worker2'}
LABEL = {'ref_short':'Référence courte','ref_long':'Référence longue',
         'main_short':'2.2 courte','main_long':'2.2 longue',
         'supplementary_short':'Sensibilité courte','supplementary_long':'Sensibilité longue',
         'qualification_short':'Pilotes courts','qualification_long':'Pilotes longs',
         'selected_baseline':'Référence sélectionnée','selected_long':'Long 04 de référence',
         'combined':'Cumul principal'}
def check(ok,why='données incohérentes'):
    if not ok:
        raise ValueError(why)

def diff(a,b,width=0):
    """Soustraction avec annulation de la largeur de l'origine commune éventuelle."""
    if a is None or b is None:
        return None
    d=[a[0]-b[1]+width,a[1]-b[0]-width]
    check(d[0]<=d[1], 'bornes incompatibles')
    return d

def sec(v):
    return [x/NS for x in v] if v is not None else None

def sign(v):
    return 'missing' if v is None else 'negative' if v[1]<0 else 'positive' if v[0]>0 else 'undecided'

def central(vs):
    v=[x for x in vs if x is not None]
    return [median(c)/NS for c in zip(*v)] if v else None

def same(a,b):
    if a is None or b is None:
        return a is b
    if isinstance(a,(list,tuple)):
        return len(a)==len(b) and all(same(x,y) for x,y in zip(a,b))
    return math.isclose(a,b,abs_tol=1e-10,rel_tol=1e-12)

def quantile(z,q):
    y=sorted(z)
    p=q*(len(y)-1)
    i=int(p)
    return y[i]+(y[min(i+1,len(y)-1)]-y[i])*(p-i)

@lru_cache(maxsize=12)
def samples(lengths):
    rng=random.Random(SEED)
    ends=[]
    for n in lengths:
        start=ends[-1].stop if ends else 0
        ends.append(range(start,start+n))
    return [tuple(i for z in ends for i in rng.choices(z,k=len(z))) for _ in range(DRAWS)]

@lru_cache(maxsize=240)
def bootstrap(values,lengths):
    draws=samples(lengths)
    return [quantile([median([col[i] for i in ix]) for ix in draws],q)/NS
            for col,q in zip(zip(*values),(.025,.975))]

def inference(values,source):
    known=[(s,tuple(v)) for s,v in zip(source,values,strict=True) if v is not None]
    counts=Counter(map(sign,values))
    n=len(known)
    k=min(n//2,n-max(counts['positive'],counts['negative']))
    p=min(1.,2*sum(math.comb(n,i) for i in range(k+1))/2**n) if n else None
    strata=sorted(set(s for s,v in known))
    data=tuple(v for k in strata for s,v in known if s==k)
    lengths=tuple(sum(s==k for s,v in known) for k in strata)
    ci=bootstrap(data,lengths) if n>=2 else None
    return dict(blocks=len(values),n=n,missing=len(values)-n,negative=counts['negative'],
                positive=counts['positive'],undecided=counts['undecided'],median_s=central(data),
                ci95_s=ci,conservative_p=p)

def holm(rows):
    running=0.
    for i,r in enumerate(sorted(rows,key=lambda r:r['conservative_p'] if r['n'] else 1.)):
        if r['n']:
            running=max(running,min(1.,(len(rows)-i)*r['conservative_p']))
            r['holm_p']=running
        else:
            r['holm_p']=None
    return rows

def metrics(t,w,origins):
    m={k+'_minus_t0':t[k] for k in END}
    for key in CROSS+ORDER:
        a,b=key.split('_minus_')
        m[key]=diff(t[a],t[b],w)
    for name,origin in origins.items():
        for k in END:
            m[k+'_minus_'+name]=diff(t[k],origin,w)
    return m

def identity(group,r):
    p,b=r['profile'],r['block']
    check(group in LABEL and p in PROFILES and type(b) is int and 1<=b<=99)
    return dict(stratum=group,block=b,profile=p,recovered=bool(r['retry_of']))

def witnesses(data,t,w,items):
    for view in ('api','cri'):
        ref=t[view+'_confirmed']
        proven=[]
        for initial,part in ((True,'initial'),(False,'replacement')):
            presence=max((v for flag,v in items if flag is initial),key=lambda v:v[0],default=None)
            d=diff(presence,ref,w)
            data[view+'_'+part+'_last_minus_confirmation']=d
            if sign(d)=='positive':
                proven.append(part)
        data[view+'_group']=('unavailable' if ref is None else 'both' if len(proven)==2
                            else proven[0] if proven else 'no_proof')

def chronology(r,w,t,origin,patch,evict):
    r['width_ns']=w
    r.update(origin)
    r['publication_width']=[w,w]
    commit=[-999,w]  # borne haute de t0 = horodatage de commit à la microseconde + 999 ns
    for target in ('available','controller'):
        r[target+'_minus_commit']=diff(r[target],commit,w)
    r['patch']=patch[0] if patch else None
    r['eviction_first']=evict[0] if evict else None
    r['eviction_last']=evict[-1] if evict else None
    r['patch_before_evictions']=bool(patch and evict and all(
        sign(diff(v,patch[0],w))=='positive' for v in evict))
    for before,after in [('available','controller'),('controller','patch'),('patch','state'),
                         ('patch','eviction_first'),('eviction_first','eviction_last')]:
        r[after+'_minus_'+before]=diff(r[after],r[before],w)
    r.update(metrics(t,w,{k:origin[k] for k in ('state','get','post')}))
    r['global_confirmed']=bool(t['linux_global'])
    for a,b in (('state','controller'),('state','eviction_last'),('decision','controller')):
        r[a+'_minus_'+b]=diff(r[a],r[b],w)
    r['linux_global_minus_linux_initial']=diff(t['linux_global'],t['linux_initial'],w)
    for k in ('api','cri'):
        r[k+'_first_minus_patch']=diff(t[k+'_first'],r['patch'],w)
    for k in ('api','cri'):
        r[k+'_confirmation_delay']=diff(t[k+'_confirmed'],t[k+'_first'],w)

def _records(path,fields):
    with path.open(encoding='utf-8-sig',newline='') as f:
        reader=csv.DictReader(f)
        names=reader.fieldnames or []
        check(len(names)==len(set(names)) and set(fields)<=set(names),
              f'{path.name} · en-tête absent, incomplet ou dupliqué')
        rows=list(reader)
    check(all(None not in row and None not in row.values() for row in rows),
          f'{path.name} · ligne incomplète')
    return rows

def _index(rows,source):
    out={}
    for row in rows:
        k=row.get('attempt')
        check(k and k not in out, f'{source} · tentative absente ou dupliquée')
        out[k]=row
    return out

def reference_verdicts(h,registry,evidence):
    """L’inclusion vient du rejeu. Seul un verdict concordant des deux registres est accepté."""
    trials=_index(_records(h/'p14-trials.csv',('attempt','block','profile','long','retry_of')),
                  'p14-trials.csv')
    raw=_index(evidence,'p14-evidence.json')
    check(all(type(x['valid']) is bool for x in evidence) and
          set(trials)=={k for k,x in raw.items() if x['valid']},
          'p14-trials.csv · ensemble des tentatives rejouées')
    shared=('attempt','trial','exp','lane','protocol','version','raw_sha256','receipt_sha256','first')
    coverage=_records(registry/'coverage.csv',shared+('profile','block','outcome','attempts','evidence'))
    attempts=_records(registry/'attempts.csv',shared+('stage','cell','status','first_outcome',
                     'retry_of','verified_in_complete','raw'))
    # Des cases du plan hors P1/P4 peuvent ne pas avoir de tentative.
    cov=_index((r for r in coverage if r['attempt'] in raw),'coverage.csv')
    log=_index((r for r in attempts if r['attempt'] in raw),'attempts.csv')
    check(set(cov)==set(trials),'coverage.csv · correspondance historique absente ou excédentaire')
    check(set(log)==set(raw),'attempts.csv · correspondance historique absente ou excédentaire')
    by_trial=Counter((r['lane'],r['trial']) for r in coverage)
    checked={}
    for aid,row in trials.items():
        x,c,a=raw[aid],cov[aid],log[aid]
        long=x['long']
        b,p=x['block'],x['profile']
        check(type(long) is bool and type(b) is int and p in PROFILES and
              (not long or p=='grace0'),'identité historique invalide')
        exp='p1' if long else 'p4'
        trial=f'p1-long-{b:02d}' if long else f'p4-b{b:02d}-{p}'
        check(row['long']==str(long) and row['block']==c['block']==str(b) and
              row['profile']==c['profile']==p,'bloc, profil ou durée historique en désaccord')
        check(c['lane']==a['lane']=='kindnet' and c['trial']==a['trial']==trial and
              c['exp']==a['exp']==exp and a['stage']=='main' and
              a['cell']==('P1/long' if long else 'P4+P1/'+p) and
              by_trial['kindnet',trial]==1 and aid.startswith('main-'+trial+'-'),
              'série historique absente, contradictoire ou dupliquée')
        check(c['version']==a['version'] in ('1.0','1.1') and
              all(c[k] and c[k]==a[k] for k in ('protocol','raw_sha256','receipt_sha256')) and
              c['evidence']==a['raw'] and c['evidence'],'sources historiques discordantes')
        retry=x['retry_of'] or ''
        check(row['retry_of']==a['retry_of']==retry and a['first']==str(not retry) and
              c['attempts']==('2' if retry else '1') and c['first']==a['first_outcome'] and
              c['first']==('invalid' if retry else c['outcome']),'données de reprise discordantes')
        if retry:
            check(retry in raw and not raw[retry]['valid'] and log[retry]['status']=='invalid'
                  and log[retry]['trial']==trial and log[retry]['stage']=='main'
                  and log[retry]['first']=='True' and log[retry]['lane']=='kindnet',
                  'tentative invalide antérieure absente ou contradictoire')
        check(a['verified_in_complete']=='True' and a['status']==c['outcome'] in ('ok','failed'),
              'verdict historique absent ou contradictoire')
        checked[aid]=(row,a['status'])
    return checked

def read_ref(h,registry=None):
    rows=[]; streams=[]; episodes=[]
    evidence=json.loads((h/'p14-evidence.json').read_text())
    summary=reference_verdicts(h,registry if registry is not None else h.parent/'export',evidence)
    uids=set(); cids=set()
    for x in evidence:
        if not x['valid']:
            continue
        row=identity('ref_long' if x['long'] else 'ref_short',x)
        key,verdict=summary[x['attempt']]
        t=x['timing_ns']
        zero=t['t0']
        w=zero[1]-zero[0]
        rel=lambda a:diff(a,zero)
        points={k:rel(v) for k,v in x['points_ns'].items()}
        origins={a:rel(t[b]) for a,b in [('available','available'),('controller','controller'),
                  ('decision','decision'),('state','state'),('get','outer_state')]}
        origins['post']=None
        meta=row.copy()
        ids=x['identities']
        originals=[v['uid'] for v in ids.values() if v['initial']]
        check(len(set(originals))==2 and len(originals)==2)
        uids.update(originals); cids.update(ids)
        chronology(row,w,points,origins,list(map(rel,t['patch'])),list(map(rel,t['evict'])))
        check(x['scale_zero'] and x['strict_first_unchanged'] and t['patch_then_evictions'])
        check(rel(t['commit'])==[-999,w])
        for k in row:
            if '_minus_' in k and k in key:
                check(same(sec(row[k]),json.loads(key[k] or 'null')),k)
        witnesses(row,points,w,[(z['initial'],rel(z['last_presence_ns'])) for z in x['episodes']])
        for v in ('api','cri'):
            check(row[v+'_group']==key[v+'_presence']==x['categories'][v]['group'],v)
        cutoff=x['horizon_s']*NS
        spans=[]
        for k,flow in sorted(x['channels'].items()):
            name,host=k.split('/')
            stream=name if name=='api' else name+('_worker2' if host.endswith('worker2') else '_worker1')
            check(flow['stable'] and stream in STREAM)
            span=diff(flow['valid_last'],x['simultaneous_reference_ns'])
            spans.append(span)
            streams.append(dict(meta,stream=stream,period_median_ns=flow['median_period_ns'],
              period_max_ns=flow['max_gap_ns'],gaps=len(flow['gaps']),invalid=len(flow['unknown']),
              returns=len(flow['returns']),last=rel(flow['valid_last']),span=span,
              met=span[0]>=cutoff,margin_ns=span[0]-cutoff,last_state=flow['last_state']))
        check(len(spans)==5 and min(s[0] for s in spans)==x['simultaneous_span_ns'][0])
        check((min(s[0] for s in spans)>=cutoff)==x['simultaneous_covered'])
        check(int(key['new_cids'])==len(ids)-2)
        row.update(events=x['events'],status=verdict,included=x['valid'],original_s=x['horizon_s'],extra_s=0,
            evidence='unique_candidate' if len(t['put_candidates'])==1 else 'get_bounds',
            status_candidates=len(t['put_candidates']),replacement_cids=len(ids)-2,
            replacement_uids=len({i['uid'] for i in ids.values()}-set(originals)),
            negative_positive=any(v['returns'] for v in x['channels'].values()),manager_s=x['manager_s'],reference=rel(x['simultaneous_reference_ns']),
            first_anchor_covered=x['covered'],legacy_covered=x['simultaneous_covered'],
            covered=x['simultaneous_covered'],span=x['simultaneous_span_ns'],
            reversed_utc=len(x['reversed_utc']),active=any(z['final_state']=='active' for z in ids.values()))
        labels={}
        for e in x['episodes']:
            episodes.append(dict(meta,entity=labels.setdefault(e['cid'],len(labels)+1),
                initial=e['initial'],episode=e['number'],first=rel(e['first_presence_ns']),
                last=rel(e['last_presence_ns']),onset=rel(e['start_ns']),end=rel(e['end_ns']),
                confirmed=bool(e['confirmed']),duration=e['duration_ns'],span_min_ns=e['span_min_ns']))
        rows.append(row)
    check(len(evidence)==51 and len(rows)==len(summary)==50 and len(uids)==100 and len(cids)==130)
    check(sum(r['events'] for r in rows)==38789 and len(streams)==250)
    short=[r for r in rows if r['stratum']=='ref_short']
    check({r['block'] for r in short if not r['global_confirmed']}==SELECT)
    check(sum(r['global_confirmed'] for r in short)==35 and sum(r['active'] for r in short)==1)
    check(sum(r['legacy_covered'] for r in short)==20 and sum(r['first_anchor_covered'] for r in short)==21)
    check(sum(r['evidence']=='unique_candidate' for r in rows)==1)
    check({(x['block'],x['profile']) for x in short if x['active']}=={(12,'sigterm')})
    check(all(x['profile']=='sigterm' for x in short if not x['global_confirmed']))
    check(all(x['profile']=='sigterm' for x in short if x['cri_group']=='replacement'))
    check(all(x['profile']=='grace0' for x in short if x['api_group'] in ('initial','both')))
    check({x['block'] for x in rows if x['stratum']=='ref_long' and not x['legacy_covered']}=={4})
    return rows,streams,episodes


def group_by(rows,k):
    d=defaultdict(list)
    for x in rows:
        d[x[k]].append(x)
    return d

def recheck_follow(x,flows):
    ref=x['reference_ns']
    width=x['t0_width_ns']
    horizon=x['original_s']*NS
    def point(v):
        return [v-width,v] if v is not None else None
    original=ref[1]+horizon if ref else None
    cap=original+30*NS if ref else None
    last=[f['confirmation']['bounds_ns'][1] for f in flows if f['confirmation']]
    target=max([ref[1]]+last)+horizon+10*NS if ref and len(last)==5 else None
    check(point(original)==x['initial_target_ns'] and point(cap)==x['cap_ns'] and
          point(target)==x['required_ns'],'échéance')
    rearmed=bool(ref and any(not f['confirmation'] or f['confirmation']['event']!=f['reference_event']
                             for f in flows))
    check(x['rearmed']==rearmed,'réarmement')
    for f in flows:
        left=f['legacy_before']
        right=f['legacy_reached']
        check(not left or (original is not None and left['bounds_ns'][1]<=original))
        check(not right or (original is not None and right['bounds_ns'][0]+width>=original))
        bound=f['last']['bounds_ns']
        met=bool(target is not None and f['last']['state']=='ABSENT'
                 and bound[0]+width>=target and bound[1]<=cap)
        check(f['met']==met,'couverture flux')
    legacy=all(f['legacy_reached'] for f in flows)
    covered=legacy and all(f['met'] for f in flows) and not x['unbound']
    check(legacy==x['legacy_covered'] and covered==x['covered'] and covered!=x['censored'])
    check(not (x['censored'] or x['post_stop_nonabsence']) or not x['global_stop_confirmed'])
    if x['state_evidence']=='attributed_put':
        a,b=x['write_ns'],x['state_outer_ns']
        check(x['state_ns']==[max(a[0],b[0]),min(a[1],b[1])] and x['status_http']==200)
        check(x['request_rv']!=x['response_rv'])
        check(all(x[k] for k in ('reconcile','state_uid','request_rv','response_rv')))
    else:
        check(x['state_ns']==x['state_outer_ns'] and x['write_ns'] is None)

def recheck_history(x,flows,history,processes):
    """Recouper les tables publiables sans écrire leurs identifiants pseudonymes."""
    out=[]
    by_stream=group_by(history,'stream')
    check(set(by_stream)==STREAM,'flux incomplets dans la chronologie')
    check(sum(v['returns'] for v in flows)==x['returns_after_absence'])
    spans=[v['observed_after_reference_ns'] for v in flows]
    check(x['all_flows_after_reference_ns']==([min(z) for z in zip(*spans)] if all(spans) else None))
    meta=identity(x['group'],x)
    initial={(z['uid'],z['cid']) for z in processes if z['initial']}
    check(len(initial)==2 and len({u for u,c in initial})==2 and len({c for u,c in initial})==2,
          'deux répliques initiales attendues')
    check(all(any(z['cid']==c and z['role']=='pid1' for z in processes) for u,c in initial),
          'PID 1 initial absent')
    for f in flows:
        seq=by_stream[f['stream']]
        check(sum(v['count'] for v in seq)==f['samples'],'nombre de lectures')
        check(seq[-1]['last']==f['last']['event'] and seq[-1]['last_ns']==f['last']['bounds_ns']
              and seq[-1]['state']==f['last']['state'],'dernier relevé')
        for i,v in enumerate(seq,1):
            check(v['state'] in ('ABSENT','PRESENT','UNKNOWN') and type(v['count']) is int and v['count']>0)
            active=v['active']
            n=sum(tuple(k) in initial for k in active) if active is not None else None
            out.append(dict(meta,stream=f['stream'],run=i,state=v['state'],samples=v['count'],
                            initial=n,other=len(active)-n if active is not None else None,
                            gap_before=v['gap_before'],first=v['first_ns'],last=v['last_ns']))
    return out

def read_new(n):
    def read(name):
        return json.loads((n/(name+'.json')).read_text())
    summary=read('summary')
    check(summary['protocol']=='2.2-kind' and summary['lineage']['protocol_sha256']==SHA22)
    check(summary['lineage']['prefix_byte_identical'] and summary['selection']=='terminal_end_and_replayed_then_offline_replay')
    trials=read('trials')
    quals=read('qualifications')
    check(len(trials)==summary['trials'] and len(quals)==summary['qualifications'])
    check(all(r['group'].startswith('qualification_') for r in quals))
    check(all(r['group'].startswith(('main_','supplementary_')) for r in trials))
    processes=group_by(read('processes'),'attempt')
    observations=group_by(read('streams'),'attempt')
    histories=group_by(read('history'),'attempt')
    sequences=[]
    runs=group_by(read('episodes'),'attempt')
    check(len(set(x['attempt'] for x in quals+trials))==len(quals)+len(trials)==len(observations))
    rows=[]; streams=[]; episodes=[]
    for x in trials+quals:
        aid=x['attempt']
        check(x['version']=='2.2-kind' and x['status'] in {'ok','failed','censored'})
        row=identity(x['group'],x)
        meta=row.copy()
        w=x['t0_width_ns']
        m=x['measurements_ns']
        points={k:m[k+'_minus_t0'] for k in END}
        origins={a:x[b+'_ns'] for a,b in [('available','availability'),('controller','controller_get'),
               ('decision','decision'),('state','state'),('get','state_outer'),('post','post')]}
        chronology(row,w,points,origins,x['patch_ns'],x['evictions_ns'])
        check(all(m[k]==row[k] for k in m),'mesures relatives')
        check(row['global_confirmed']==x['global_stop_confirmed'])
        witnesses(row,points,w,[(z['initial'],z['last_presence_ns']) for z in processes[aid]])
        for v in ('api','cri'):
            check(row[v+'_group']==x[v+'_later_group'])
            for k in ('initial','replacement'):
                name=v+'_'+k+'_last_minus_confirmation'
                check(row[name]==x[name+'_ns'],'témoin Linux')
        flows=observations[aid]
        check(len(flows)==5 and {f['stream'] for f in flows}==STREAM)
        check(x['last_coverage_count']==sum(f['met'] for f in flows))
        check(not x['covered'] or x['last_coverage_count']==5)
        check(x['state_evidence'] in ('get_bounds','attributed_put','missing'))
        check(x['original_s']==(60 if x['group'].endswith('_long') else 1) and x['extra_s']==10)
        check(x['witness_count']==2 and x['control_seconds']>=5)
        recheck_follow(x,flows)
        sequences.extend(recheck_history(x,flows,histories[aid],processes[aid]))
        row.update(events=None,status=x['status'],included=True,original_s=x['original_s'],extra_s=x['extra_s'],
            evidence=x['state_evidence'],status_candidates=x['status_candidates'],
            replacement_cids=x['replacement_cids'],replacement_uids=x['replacement_uids'],
            negative_positive=x['returns_after_absence']>0,flag_reappeared=x['reappeared'],manager_s=x['manager_elapsed_s'],reference=x['reference_ns'],
            first_anchor_covered=None,legacy_covered=x['legacy_covered'],covered=x['covered'],
            span=x['all_flows_after_reference_ns'],rearmed=x['rearmed'],censored=x['censored'],
            initial_target=x['initial_target_ns'],cap=x['cap_ns'],required=x['required_ns'],unbound=x['unbound'],
            post_stop_nonabsence=x['post_stop_nonabsence'],control_s=x['control_seconds'],
            last_covered_count=x['last_coverage_count'],last_absent_count=sum(f['last']['state']=='ABSENT' for f in flows),
            gaps=sum(f['gaps'] for f in flows),invalid_samples=sum(f['invalid'] for f in flows),
            replacements_with_pid=sum(not z['initial'] and z['role']=='pid1' for z in processes[aid]),
            initial_descendants=sum(z['initial'] and z['role']=='descendant' for z in processes[aid]),
            replacement_descendants=sum(not z['initial'] and z['role']=='descendant' for z in processes[aid]),
            witness_worker1=x['witness_lifetimes_ns']['worker1'],witness_worker2=x['witness_lifetimes_ns']['worker2'],
            status_http=x['status_http'],prior_conflict=x['prior_conflict'],patch_in_reconcile=x['patch_in_reconcile'],
            evictions_in_reconcile=x['evictions_in_reconcile'],
            active=any(z['stream'].startswith('linux') and z['last']['state']=='PRESENT' for z in flows))
        for f in flows:
            check(f['last']['state'] in ('ABSENT','PRESENT','UNKNOWN'))
            bound=f['last']['bounds_ns']
            span=diff(bound,x['reference_ns'],w)
            check(f['observed_after_reference_ns']==span)
            margin=diff(bound,x['required_ns'],w)
            check((margin[0] if margin else None)==f['margin_ns'])
            check(not f['met'] or (margin is not None and margin[0]>=0))
            streams.append(dict(meta,**{k:f[k] for k in ('stream','period_median_ns','period_max_ns',
                  'gaps','invalid','returns','met','margin_ns')},span=span,last=bound,last_state=f['last']['state'],
                  legacy_reached=f['legacy_reached']['bounds_ns'] if f['legacy_reached'] else None,
                  final_confirmation=f['confirmation']['bounds_ns'] if f['confirmation'] else None))
        labels={}
        for e in runs[aid]:
            if e['probe']=='linux':
                episodes.append(dict(meta,entity=labels.setdefault(e['cid'],len(labels)+1),
                    initial=e['initial'],episode=e['episode'],first=e['first_observed_ns'],
                    last=e['last_observed_ns'],onset=e['onset_ns'],end=e['end_ns'],confirmed=bool(e['confirmation']),
                    duration=e['duration_ns'],span_min_ns=e['minimum_observed_span_ns']))
        rows.append(row)
    for name,g in group_by(rows,'stratum').items():
        check(len(g)==summary['groups'][name]['n'])
    return rows,streams,episodes,summary,sequences

def by_block(rows):
    boxes=defaultdict(dict)
    for r in rows:
        if r['stratum'] not in ('main_short','ref_short','supplementary_short'):
            continue
        key=(r['stratum'],r['block'])
        check(r['profile'] not in boxes[key],'profil dupliqué')
        boxes[key][r['profile']]=r
    result=[]
    for (name,b),g in sorted(boxes.items()):
        complete=set(g)==set(PROFILES)
        a=g.get('grace0'); z=g.get('sigterm')
        measures={k:diff(a[k],z[k]) for k in a if '_minus_' in k} if complete else {}
        # Aucune différence de taux ou de médianes marginales ne sert d'effet apparié.
        result.append(dict(stratum=name,block=b,complete=complete,recovered=any(r['recovered'] for r in g.values()),
                      missing=','.join(k for k in PROFILES if k not in g),**measures))
    return result

def families(g):
    second='get' if g=='combined' else 'state'
    common=[k+'_minus_'+v for k in END[:4] for v in ('t0',second)]
    linux=[k+'_minus_'+v for k in (END[4:5] if g=='combined' else END[4:]) for v in ('t0',second)]
    extended=common+linux+list(CROSS)
    if g in ('selected_baseline','ref_short'):
        extended+=list(ORDER)
    groups=dict(api_cri=common,extended=extended)
    if g in ('main_short','supplementary_short'):
        groups['post_sensitivity']=[k+'_minus_post' for k in END]
    return groups

def panels(blocks):
    complete=[r for r in blocks if r['complete']]
    base=group_by(complete,'stratum')
    base['selected_baseline']=[b for b in base['ref_short'] if b['block'] in SELECT]
    if base['main_short']:
        check(not {r['block'] for r in base['main_short']}&{r['block'] for r in base['ref_short']})
        base['combined']=base['ref_short']+base['main_short']
    out=[]
    for name,group in base.items():
        for cohort in ('first','including_recovered'):
            kept=[r for r in group if cohort!='first' or not r['recovered']]
            if not kept:
                continue
            for family,keys in families(name).items():
                stats=[]
                for key in keys:
                    stats.append(dict(stratum=name,cohort=cohort,family=family,metric=key,
                                  **inference([r[key] for r in kept],[r['stratum'] for r in kept])))
                out.extend(holm(stats))
    return out

def validate(h,n,blocks,stats):
    stats_by={(r['stratum'],r['cohort'],r['family'],r['metric']):r for r in stats}
    with (h/'p14-sign.csv').open() as f:
        ref=list(csv.DictReader(f))
    for x in ref:
        name,cohort={'original_first':('ref_short','first'),'original_recovered':('ref_short','including_recovered'),
             'selected_baseline':('selected_baseline','including_recovered')}[x['cohort']]
        for family,col in [('extended','holm_all'),('api_cri','holm_eight')]:
            if x['metric'] not in families(name)[family]:
                continue
            r=stats_by[name,cohort,family,x['metric']]
            for field in ('n','negative','positive','undecided','median_s','ci95_s','conservative_p','holm_p'):
                target=x[{'undecided':'uncertain','holm_p':col}.get(field,field)]
                check(same(r[field],json.loads(target or 'null')),f'contrôle référence {name} {cohort} {field} {x["metric"]}')
    nb={(b['stratum'],b['block']):b for b in blocks if b['stratum']!='ref_short'}
    jt=json.loads((n/'triplets.json').read_text())
    check(len(nb)==len(jt))
    for x in jt:
        b=nb[x['group'],x['block']]
        check(x['complete']==b['complete'] and x['recovered']==b['recovered'])
        check(all(v['bounds_ns']==b[k] and v['sign']==sign(b[k]) for k,v in x['effects'].items()))
    js=json.loads((n/'signs.json').read_text())
    for x in js:
        r=stats_by[x['group'],x['cohort'],x['family'],x['metric']]
        for field in ('n','missing','negative','positive','undecided','median_s','ci95_s','conservative_p','holm_p'):
            check(same(r[field],x[field]),f'contrôle 2.2 {field}')
    return dict(reference_contrasts=len(ref),new_contrasts=len(js),new_triplets_checked=len(jt))

def verify_old_tables(h,rows,blocks):
    ref=[r for r in rows if r['stratum']=='ref_short']
    long=[r for r in rows if r['stratum']=='ref_long']
    group={'original_first':[r for r in ref if not r['recovered']], 'original_recovered':ref,
           'selected_baseline':[r for r in ref if r['block'] in SELECT],
           'long_baseline':long,'long04_baseline':[r for r in long if r['block']==4],
           'retry_only':[r for r in ref if r['recovered']]}
    def counts(values):
        return dict(Counter('uncertain' if sign(v)=='undecided' else sign(v) for v in values))
    def compare(x,values):
        check(same(central(values),json.loads(x['median_s'] or 'null')), x.get('stage',x.get('metric')))
        check(int(x['n'])==sum(v is not None for v in values))
        check(counts(values)==json.loads(x.get('counts',x.get('signs'))),'signes référence')
    with (h/'p14-decomposition.csv').open() as f:
        stages=list(csv.DictReader(f))
    for x in stages:
        k=x['stage'].replace('first_evict','eviction_first').replace('last_evict','eviction_last')
        k=k.replace('api_confirmed_minus_api_first','api_confirmation_delay').replace(
                    'cri_confirmed_minus_cri_first','cri_confirmation_delay')
        if k.endswith('_minus_t0') and k[:-9] in rows[0]:
            k=k[:-9]
        values=[r[k] for r in group[x['cohort']] if r['profile']==x['profile']]
        check(len(values)==int(x['total']))
        compare(x,values)
    with (h/'p14-sensitivity.csv').open() as f:
        omit=list(csv.DictReader(f))
    for x in omit:
        values=[r[x['metric']] for r in blocks if r['stratum']=='ref_short' and str(r['block'])!=x['omitted']]
        compare(x,values)
    return dict(reference_decomposition=len(stages),reference_omission=len(omit))

def e1(h):
    with (h/'rq2-e1.csv').open() as f:
        rows=list(csv.DictReader(f))
    values=json.loads((h/'historical.json').read_text())['e1']
    keys=('marker_ratio_pct','post_write_lower_s','post_write_upper_s','t0_to_api_s')
    result={k:median(float(r[k]) for r in rows) for k in keys}
    check(len(rows)==30 and all(same(result[k],values[k]['median']) for k in keys))
    outside=[r for r in rows if float(r['marker_minus_t0_s'])<0]
    check(len(outside)==1)
    return dict(result,n=len(rows),outlier_ratio_pct=float(outside[0]['marker_ratio_pct']),
                outlier_delta_s=float(outside[0]['marker_minus_t0_s']))


def rate_ci(rows,key):
    # Le bloc, et non le nombre de lectures ou de PID, est l'unité d'échantillonnage.
    groups=group_by(rows,'block')
    sums=[]; sizes=[]
    for block,items in sorted(groups.items()):
        valid=[x for x in items if x[key]!='unavailable']
        if valid:
            sizes.append(len(valid))
            sums.append(sum(x[key]!='no_proof' for x in valid))
    if len(sizes)<2:
        return None
    return fraction_boot(tuple(sums),tuple(sizes))

@lru_cache(maxsize=128)
def fraction_boot(sums,sizes):
    fractions=[sum(sums[i] for i in ix)/sum(sizes[i] for i in ix) for ix in samples((len(sums),))]
    return [quantile(fractions,q) for q in (.025,.975)]

def tabulate(rows):
    check(all(type(r.get('included')) is bool for r in rows),'indicateur d’inclusion absent')
    rows=[r for r in rows if r['included']]
    check(all(r['status'] in ('ok','failed','censored') for r in rows),'verdict expérimental invalide')
    by=group_by(rows,'stratum')
    by['selected_baseline']=[x for x in by['ref_short'] if x['block'] in SELECT]
    by['selected_long']=[x for x in by['ref_long'] if x['block']==4]
    summary=[]; timeline=[]
    for name in LABEL:
        group=by.get(name,[])
        for profile in ('all',)+PROFILES:
            g=[r for r in group if profile in ('all',r['profile'])]
            if not g:
                continue
            verdicts=Counter(x['status'] for x in g)
            data=dict(stratum=name,profile=profile,n=len(g),blocks=len(set(x['block'] for x in g)),
                      recovered=sum(x['recovered'] for x in g),failed=verdicts['failed'],
                      censored=sum(x.get('censored',False) for x in g),rearmed=sum(x.get('rearmed',False) for x in g),
                      replacements=sum(x['replacement_cids']>0 for x in g),replacement_cids=sum(x['replacement_cids'] for x in g),
                      replacement_uids=sum(x['replacement_uids'] for x in g),
                      negative_positive=sum(x['negative_positive'] for x in g),
                      initial_confirmed=sum(x['linux_initial_minus_t0'] is not None for x in g),
                      global_confirmed=sum(x['global_confirmed'] for x in g),
                      global_missing_last_active=sum(not x['global_confirmed'] and x['active'] for x in g),
                      original_s=g[0]['original_s'],extra_s=g[0]['extra_s'],legacy_covered=sum(x['legacy_covered'] for x in g),
                      covered=sum(x['covered'] for x in g),patch_first=sum(x['patch_before_evictions'] for x in g),
                      unique_candidate=sum(x['evidence']=='unique_candidate' for x in g),
                      attributed_put=sum(x['evidence']=='attributed_put' for x in g),
                      get_bounds=sum(x['evidence']=='get_bounds' for x in g))
            for view in ('api','cri'):
                key=view+'_group'
                c=Counter(x[key] for x in g)
                for k in ('initial','replacement','both','no_proof','unavailable'):
                    data[view+'_'+k]=c[k]
                data[view+'_denominator']=len(g)-c['unavailable']
                data[view+'_proven']=c['initial']+c['replacement']+c['both']
                data[view+'_fraction_ci95']=rate_ci(g,key)
            summary.append(data)
            keys=['publication_width','available','controller','decision','state','get','post','patch','eviction_first','eviction_last',
                  'reference','span','api_confirmation_delay','cri_confirmation_delay']
            for key in keys+[k for k in g[0] if '_minus_' in k]:
                values=[x[key] for x in g]
                c=Counter(map(sign,values))
                timeline.append(dict(stratum=name,profile=profile,metric=key,n=len(g)-c['missing'],
                      missing=c['missing'],median_s=central(values),negative=c['negative'],
                      positive=c['positive'],undecided=c['undecided']))
    return summary,timeline

def confirm_summary(profiles,summary):
    for row in profiles:
        name=row['stratum']
        if row['profile']!='all' or name not in summary['groups']:
            continue
        x=summary['groups'][name]
        for k,r in [('n','n'),('legacy_covered','original_covered'),('covered','covered'),('censored','censored'),
                    ('rearmed','rearmed'),('replacements','replacement_trials'),
                    ('negative_positive','negative_then_positive_trials'),('global_confirmed','global_confirmed')]:
            check(row[k]==x[r],k)
        for view in ('api','cri'):
            check(all(row[view+'_'+k]==v for k,v in x[view+'_later'].items()))
    ref=next(p for p in profiles if p['stratum']=='ref_short' and p['profile']=='all')
    check([ref[k] for k in ('api_initial','api_both','api_replacement','cri_initial','cri_both',
          'cri_replacement','replacements','negative_positive')]==[9,6,11,0,0,11,28,16])

def fmt(bounds):
    if bounds is None:
        return '—'
    return ('[%.3f à %.3f]'%tuple(bounds)).replace('.',',').replace('-','−')

def pct(bounds):
    if bounds is None:
        return '—'
    return ('%.1f à %.1f %%'%(bounds[0]*100,bounds[1]*100)).replace('.',',')

def audit_notes(rows,flows,episodes,seq):
    """Deux chronologies contrastées, plus la réserve de liaison si elle est présente."""
    out=[]
    def select(data,b):
        return [r for r in data if r['stratum']=='main_short' and r['block']==b and r['profile']=='sigterm']
    for b in (19,20,22):
        case=select(rows,b)
        if not case:
            continue
        check(len(case)==1)
        x=case[0]
        if b==22:
            if x['unbound']:
                returns=[v for v in select(seq,b) if v['stream']=='api' and v['state']=='PRESENT'
                         and sign(diff(v['first'],x['api_confirmed_minus_t0'],x['width_ns']))=='positive']
                if returns:
                    out.append(f"En B22 sous `sigterm`, l’API retrouve une phase `Running` à {fmt(sec(returns[0]['first']))} s. Une instance reste sans liaison Linux vérifiée. Le dernier relevé satisfait l’horizon dans {x['last_covered_count']}/5 flux. La fin globale reste censurée.")
            continue
        ep=[z for z in select(episodes,b) if not z['initial']]
        if not ep:
            continue
        last=max(ep,key=lambda e:e['last'][0])
        for v in ('api','cri'):
            ref=x[v+'_confirmed_minus_t0']
            check(diff(last['last'],ref,x['width_ns'])==x[v+'_replacement_last_minus_confirmation'],
                  'décalage de la présence du remplaçant')
        start=fmt(sec(last['first']))
        observed=fmt(sec(last['last']))
        api=fmt(sec(x['api_confirmed_minus_t0']))
        cri=fmt(sec(x['cri_confirmed_minus_t0']))
        minimum=('%.3f'%(last['span_min_ns']//1000000/1000)).replace('.',',')
        if b==19 and x['global_confirmed'] and x['rearmed'] and x['evidence']=='attributed_put':
            check(x['covered'] and x['last_covered_count']==5)
            out.append(f"**B19, `sigterm`, suivi réarmé.** Le PUT attribué borne l’état révoqué à {fmt(sec(x['state']))} s depuis t₀. Le CRI confirme l’absence à {cri} s et l’API à {api} s. Linux observe ensuite un remplaçant à {start} s et le voit encore à {observed} s. Sa présence observée couvre au moins {minimum} s. La fin globale est bornée à {fmt(sec(x['linux_global_minus_t0']))} s. Les cinq flux atteignent la nouvelle échéance.")
        if b==20 and x['censored'] and not x['global_confirmed']:
            late=fmt(sec(x['api_replacement_last_minus_confirmation']))
            later=fmt(sec(x['cri_replacement_last_minus_confirmation']))
            z=[f for f in select(flows,b) if f['stream'].startswith('linux') and not f['final_confirmation']]
            if len(z)==1:
                tail=[v for v in select(seq,b) if v['stream']==z[0]['stream']][-1]
                upper=diff(tail['last'],tail['first'],x['width_ns'])[1]
                check(tail['state']=='ABSENT' and upper<NS)
                text=(f"**B20, `sigterm`, suivi censuré.** Après les confirmations CRI à {cri} s et API à {api} s, le remplaçant reste observable sur une période d’au moins {minimum} s. Le dernier relevé Linux positif à {observed} s se situe {late} s après la confirmation API et {later} s après la confirmation CRI. Les {tail['samples']} derniers relevés Linux négatifs du même nœud couvrent moins d’une seconde. La fin globale manque malgré les cinq derniers états négatifs.")
                check(x['last_absent_count']==5 and not last['confirmed'])
                out.append(text)
    return out


def manuscript(summary,profiles,timeline,stats,rows,blocks,e,flows,episodes,seq):
    overall={p['stratum']:p for p in profiles if p['profile']=='all'}
    nxt=[x for x in rows if x['stratum'].startswith(('main_','supplementary_'))]
    letters={'api_first':'API première','api_confirmed':'API confirmée','cri_first':'CRI première',
             'cri_confirmed':'CRI confirmée','linux_initial':'Linux initial','linux_global':'Linux global'}
    t={(r['stratum'],r['profile'],r['metric']):r for r in timeline}
    med=lambda s,p,k:fmt(t[s,p,k]['median_s'])
    failed=sum(r['status']=='failed' for r in nxt)
    censored=sum(r['censored'] for r in nxt)
    overlap=sum(r['censored'] and r['status']=='failed' for r in nxt)
    current=[f for f in flows if not f['stratum'].startswith('qualification_')]
    lines=['## RQ2 et RQ3 · De la révocation à la fin observable',
           '',
           f"Les 50 essais de référence retenus représentent 38 789 événements. La reprise 2.2 compte {len(nxt)} essais rejoués, dont {failed} avec le verdict `failed`. La censure du suivi concerne {censored} essais, dont {overlap} classés `failed`. Les deux décomptes peuvent se recouper. Les {summary['qualifications']} pilotes rejoués restent à part. Les tentatives invalides sont exclues. Une reprise technique valide est conservée uniquement dans les analyses avec reprises.",
           '',
           '### RQ2 · Chronologie et choix de l’origine',
           '',
           'Dans E1, série historique distincte de 30 répétitions, la médiane de t₀ à l’absence API vaut %.3f s. Le délai après écriture est borné à %s s. Le ratio médian fondé sur le marqueur vaut %.1f %%. Un marqueur précède t₀ de %.3f s et donne %.1f %%. Ce ratio ne mesure donc pas une fraction causale.'%(
              e['t0_to_api_s'],fmt([e['post_write_lower_s'],e['post_write_upper_s']]),e['marker_ratio_pct'],
              -e['outlier_delta_s'],e['outlier_ratio_pct']),
           '',
           "Pour P1/P4, les intervalles en secondes bornent les médianes depuis t₀. L’API mesure l’absence de Pod ciblé en phase `Running`. Un objet Pod peut rester visible. Le CRI mesure l’absence d’instance active sur les deux nœuds. La première absence ouvre une séquence stable d’au moins une seconde. La confirmation en marque la validation. Le pas visé est de 250 ms, avec un écart maximal admis de 750 ms. La fin Linux est bornée entre dernière présence et première absence, sous réserve de confirmation. La colonne globale inclut les remplaçants et donne le nombre de fins confirmées.",
           '',
           '| Série | Profil | n | État borné | API confirmée | CRI confirmé | Linux initial | Linux global (n) |',
           '|---|---|---:|---|---|---|---|---|']
    for p in profiles:
        s,q=p['stratum'],p['profile']
        if s.startswith(('selected','qualification')) or q=='all':
            continue
        names=['state']+[x+'_minus_t0' for x in END[1:4:2]+END[4:]]
        lines.append(f"| {LABEL[s]} | {q} | {p['n']} | "+' | '.join(med(s,q,k) for k in names)+f" ({p['global_confirmed']}) |")
    lines+=[
        '',
        "Dans les 50 essais de référence, la demande de zéro réplique précède les évictions. Un seul PUT d’état est isolable sur 50. Pour les autres, deux lectures GET encadrent la transition. "
        + (f"En 2.2, l’attribution de l’écriture est possible dans {sum(x['evidence']=='attributed_put' for x in nxt)}/{len(nxt)} cas. L’encadrement GET est retenu dans {sum(x['evidence']=='get_bounds' for x in nxt)}/{len(nxt)} cas. " if nxt else '')
        + "Le délai entre la disponibilité et la lecture du contrôleur, le PATCH, les évictions et l’état sont détaillés dans `chronologies.csv`. Les différences sont calculées par essai avant agrégation. Une origine commune est annulée une seule fois.",
        '',
        '### RQ3 · Activité encore observable après confirmation',
        '',
        'La borne basse d’un relevé positif Linux doit dépasser strictement la borne haute de la confirmation. Les trois nombres entre parenthèses comptent les preuves concernant les processus initiaux seuls, les deux catégories, puis les remplaçants seuls. Une présence ne date pas la dernière instruction CPU. Une absence de preuve ne garantit pas l’arrêt.',
        '',
        '| Série | n | Après API | Après CRI | Avec remplaçant | Retour après absence | Fin globale | Horizon initial / final |',
        '|---|---:|---|---|---:|---:|---:|---:|']
    for s,p in overall.items():
        if s.startswith(('qualification','selected')):
            continue
        cells=[f"{p[v+'_proven']}/{p[v+'_denominator']} ({p[v+'_initial']}, {p[v+'_both']}, {p[v+'_replacement']})" for v in ('api','cri')]
        lines.append(f"| {LABEL[s]} | {p['n']} | "+' | '.join(cells)+f" | {p['replacements']} | {p['negative_positive']} | {p['global_confirmed']} | {p['legacy_covered']} / {p['covered']} |")
    short=overall['ref_short']
    lines+=['',
       f"Pour les 45 essais courts de référence, les IC à 95 % par bloc vont de {pct(short['api_fraction_ci95'])} après API et de {pct(short['cri_fraction_ci95'])} après CRI. Les 15 preuves portant sur les processus initiaux après API relèvent de `grace0`. Les 11 preuves après CRI concernent des remplaçants sous `sigterm`. Les dix fins globales manquantes concernent aussi ce profil. Neuf séquences restent sans confirmation et B12 présente encore une activité Linux au dernier relevé.",
       '',
       "L’horizon initial vaut 1 s pour les courts et 60 s pour les longs après la confirmation simultanée des cinq flux. En référence, 21/45 atteignent 1 s depuis les premières confirmations indépendantes, 20/45 depuis la confirmation simultanée après réarmement de B09. Le minimum des cinq flux sur le long 04 reste sous 60 s. En 2.2, le suivi demande 10 s de plus avec un plafond de 30 s après l’échéance initiale. Un retour après absence sur un flux diffère de la seule observation d’un nouveau conteneur. Les présences ultérieures et les fins globales restent séparées par durée de suivi.",
       '',
       '### Contrastes appariés par bloc',
       '',
       "Chaque contraste soustrait `sigterm` à `grace0` dans un triplet complet. Un signe négatif favorise une observation plus précoce sous `grace0`. Les huit tests principaux comparent première absence à première absence et confirmation à confirmation pour API et CRI, avec deux origines. Le cumul conserve les strates et utilise l’encadrement GET commun pour l’état. Chaque strate seule conserve sa définition native.",
       '',
       '| Série et origine | Critère | n | Médiane (s) | IC 95 % (s) | − / + / ? | p Holm |',
       '|---|---|---:|---|---|---:|---:|']
    index={(x['stratum'],x['cohort'],x['family'],x['metric']):x for x in stats}
    lead='combined' if 'combined' in {x['stratum'] for x in stats} else 'ref_short'
    for group in ('ref_short','main_short','combined','selected_baseline','supplementary_short'):
        origins=['t0','get' if group=='combined' else 'state'] if group==lead else ['t0']
        for k in (END[:4]+END[4:5] if group==lead else END[1:4:2]):
            for o in origins:
                family='extended' if k.startswith('linux') else 'api_cri'
                x=index.get((group,'including_recovered',family,k+'_minus_'+o))
                if not x:
                    continue
                tag={'t0':'t₀','get':'GET','state':'état'}[o]
                ph=('%.4g'%x['holm_p']).replace('.',',') if x['n'] else '—'
                lines.append(f"| {LABEL[group]} · {tag} | {letters[k]} | {x['n']} | {fmt(x['median_s'])} | {fmt(x['ci95_s'])} | {x['negative']} / {x['positive']} / {x['undecided']} | {ph} |")
    def effect(group,key,cohort='including_recovered'):
        return index[group,cohort,'extended',key]
    first=[effect('ref_short',view+'_confirmed_minus_t0','first') for view in ('api','cri')]
    glob=effect('ref_short','linux_global_minus_t0')
    asym=effect('ref_short','api_confirmed_minus_cri_first')
    lines+=['',
       f"Les effets du tableau incluent les reprises. Sans la reprise B03, les 14 triplets de référence donnent {fmt(first[0]['median_s'])} s pour la confirmation API et {fmt(first[1]['median_s'])} s pour le CRI depuis t₀. Le contraste asymétrique historique API confirmée moins première absence CRI vaut {fmt(asym['median_s'])} s sur 15 triplets. La fin globale ne fournit que {glob['n']} paires, avec un IC de {fmt(glob['ci95_s'])} s.",
       '',
       f"En 2.2, le nombre de triplets principaux complets est de {sum(x['complete'] for x in blocks if x['stratum']=='main_short')} pour un total de {sum(1 for x in blocks if x['stratum']=='main_short')} parmi les blocs entamés. La sensibilité cible dix blocs dont la fin globale manquait sous `sigterm` et le long 04. Les répétitions prolongées constituent des essais distincts. Elles ne complètent aucune trajectoire censurée.",
       '',
       "Les IC enveloppent les percentiles 2,5 et 97,5 des bornes sur 10 000 rééchantillonnages de blocs, graine 20261227. Les tests de signes bilatéraux attribuent les indécidables dans le sens le moins favorable au rejet. Holm corrige chaque famille au sein de chaque analyse. Les critères Linux relèvent de la famille étendue, distincte des huit tests principaux. Les petits effectifs et la sélection des blocs de sensibilité limitent la généralisation.",
       '',
       "Les fichiers `profils.csv`, `chronologies.csv`, `essais.csv`, `flux.csv`, `episodes-linux.csv`, `sequences.csv`, `blocs.csv` et `signes.csv` donnent les dénominateurs et les bornes. Les temps détaillés sont en nanosecondes, les médianes et IC de délais en secondes. Une cellule vide indique une valeur indisponible. Les durées minimales des remplaçants commencent à leur première observation et ne renseignent pas l’instant exact de création."]
    if 'main_short' in overall:
        q=overall['main_short']
        observed=(f"Sur les courts 2.2, le suivi se réarme dans {q['rearmed']}/{q['n']} cas. Les IC à 95 % par bloc vont de {pct(q['api_fraction_ci95'])} après API et de {pct(q['cri_fraction_ci95'])} après CRI."
                  +f" Parmi les fins globales non confirmées, le dernier relevé Linux est positif dans {q['global_missing_last_active']} cas.")
        periods=[f['period_median_ns'] for f in current if f['period_median_ns'] is not None]
        if periods:
            low,high=("%.1f"%(v/10**6) for v in (min(periods),max(periods)))
            invalid=sum(f['invalid'] for f in current)
            gaps=sum(f['gaps'] for f in current)
            inv='lecture invalide' if invalid==1 else 'lectures invalides'
            gap='rupture de cadence' if gaps==1 else 'ruptures de cadence'
            cadence=f" Les périodes médianes des {len(current)} flux de reprise hors pilotes vont de {low} à {high} ms, avec {invalid} {inv} et {gaps} {gap}."
            observed+=re.sub(r'(?<=\d)\.(?=\d)', ',', cadence)

        if 'supplementary_short' in overall:
            selected=next((x for x in profiles if x['stratum']=='supplementary_short' and x['profile']=='sigterm'),None)
            if selected:
                observed+=f" Parmi les répétitions ciblées sous `sigterm`, {selected['global_confirmed']}/{selected['n']} apportent une fin globale confirmée."
        pos=lines.index('### Contrastes appariés par bloc')
        notes=audit_notes(rows,flows,episodes,seq)
        lines[pos:pos]=[observed,'']+[part for text in notes for part in (text,'')]
    api=effect(lead,'api_confirmed_minus_t0')
    cri=effect(lead,'cri_confirmed_minus_t0')
    init=effect(lead,'linux_initial_minus_t0')
    if sign(api['median_s'])=='negative' and sign(cri['median_s'])=='positive' and sign(init['median_s'])=='positive':
        body="Sur les médianes appariées depuis t₀, `grace0` avance la confirmation API mais retarde la confirmation CRI et la fin des processus initiaux. Une disparition plus rapide de l’état `Running` ne suffit donc pas à établir un arrêt plus rapide."
        pos=next(i for i,v in enumerate(lines) if v.startswith('Les effets du tableau'))
        lines[pos:pos]=[body,'']
    if lead=='combined':
        first_api=effect(lead,'api_confirmed_minus_t0','first')
        first_cri=effect(lead,'cri_confirmed_minus_t0','first')
        common=index[lead,'including_recovered','api_cri','api_confirmed_minus_get']
        ph=('%.4g'%common['holm_p']).replace('.',',') if common['n'] else '—'
        body=(f"En excluant tous les blocs avec reprise technique, le cumul depuis t₀ donne {fmt(first_api['median_s'])} s sur {first_api['n']} paires API et {fmt(first_cri['median_s'])} s sur {first_cri['n']} paires CRI. "
              f"Depuis l’état borné par GET, {common['undecided']}/{common['n']} signes de la confirmation API sont indécidables dans le cumul avec reprises. La valeur p corrigée vaut {ph}. "
              "Le test conservateur et l’IC descriptif répondent à des questions distinctes.")
        pos=next(i for i,v in enumerate(lines) if v.startswith('En 2.2, le nombre de triplets'))
        lines[pos:pos]=[body,'']
    lines[6]=re.sub(r'(?<=\d)\.(?=\d)', ',', lines[6])
    return '\n'.join(lines)+'\n'


def csv_table(path,rows):
    cols=list(dict.fromkeys(k for r in rows for k in r))
    with path.open('x',encoding='utf-8',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=cols,lineterminator='\n')
        writer.writeheader()
        for row in rows:
            writer.writerow({k:json.dumps(v,separators=(',',':'),ensure_ascii=False,allow_nan=False)
                             if isinstance(v,(list,dict)) else int(v) if type(v) is bool else v
                             for k,v in row.items()})

def source_hashes(h,n):
    paths={'reference':(h,('p14-evidence.json','p14-trials.csv','p14-sign.csv','p14-decomposition.csv','p14-sensitivity.csv','rq2-e1.csv','historical.json')),
           'verdicts':(n.parent,('coverage.csv','attempts.csv')),
           'reprise':(n,('trials.json','qualifications.json','streams.json','episodes.json','history.json',
                  'processes.json','summary.json','triplets.json','signs.json'))}
    return {name:{f:hashlib.sha256((root/f).read_bytes()).hexdigest() for f in files}
                 for name,(root,files) in paths.items()}

def build(h,n,dest):
    check(not dest.exists(),'destination déjà occupée')
    hashes=source_hashes(h,n)
    old,fs,ep=read_ref(h,n.parent)
    recent,ns,ne,summary,seq=read_new(n)
    rows=old+recent
    check(len(fs+ns)==5*len(rows))
    effect_blocks=by_block(rows)
    stats=panels(effect_blocks)
    checks=validate(h,n,effect_blocks,stats)
    checks.update(verify_old_tables(h,old,effect_blocks))
    checks['reference_verdicts_joined']=len(old)
    profiles,timeline=tabulate(rows)
    confirm_summary(profiles,summary)
    e=e1(h)
    report=manuscript(summary,profiles,timeline,stats,rows,effect_blocks,e,ns,ne,seq)
    check(source_hashes(h,n)==hashes,'la source a changé')
    meta=dict(inputs_sha256=hashes,reference_valid=50,reference_invalid=1,reference_events=38789,
       reference_original_uids=100,reference_cids=130,reference_streams=250,
       reference_first_anchor_covered=21,reference_simultaneous_covered=20,
       controls=checks,protocol_sha256=SHA22,e1=e,qualifications=summary['qualifications'],
       new_trials=summary['trials'],invalid=summary['attempts'].get('invalid',0),
       invalid_prior=summary['attempts'].get('invalid_prior',0),
       new_follow_censored=sum(x['censored'] for x in recent if not x['stratum'].startswith('qualification_')),
       new_streams_checked=len(ns),new_runs_checked=len(seq),
       strata=dict(Counter(r['stratum'] for r in rows)),seed=SEED,resamples=DRAWS,
       complete_triplets=dict(Counter(x['stratum'] for x in effect_blocks if x['complete'])),
       units={'essais,flux,episodes-linux,blocs,sequences':'ns depuis t0 ou differences en ns sauf suffixes explicites',
              'chronologies,signes':'secondes pour les intervalles temporels',
              'profils':'effectifs et IC de proportions entre 0 et 1'},
       holm_family_sizes={s:{k:len(v) for k,v in families(s).items()} for s in sorted(set(r['stratum'] for r in stats))})
    dest.mkdir(mode=0o700)
    for name,data in [('profils',profiles),('chronologies',timeline),('essais',rows),('flux',fs+ns),
                      ('episodes-linux',ep+ne),('sequences',seq),('blocs',effect_blocks),('signes',stats)]:
        csv_table(dest/(name+'.csv'),data)
    (dest/'controle.json').write_text(json.dumps(meta,indent=2,ensure_ascii=False,allow_nan=False)+'\n',encoding='utf-8')
    (dest/'RQ23.md').write_text(report,encoding='utf-8')
    return meta

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('HIST','NEW','DEST'):
        parser.add_argument(name,type=Path)
    args=parser.parse_args()
    meta=build(args.HIST,args.NEW,args.DEST)
    print(json.dumps({k:meta[k] for k in ('reference_valid','new_trials','qualifications','controls','complete_triplets')}))

if __name__=='__main__':
    main()

