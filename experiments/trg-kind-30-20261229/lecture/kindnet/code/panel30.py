"""Projection sans identifiants locaux et contrastes prévus pour 3.0. Jamais de résultat implicite."""
import itertools, json, math, random, sys
from pathlib import Path
from statistics import median, quantiles
from collections import defaultdict, Counter

if __package__:
    from .design30 import design, SEED
    from .history30 import survival, NS, partition
    from .replay30 import must, split
else:
    from design30 import design, SEED
    from history30 import survival, NS, partition
    from replay30 import must, split

PLAN={r['id']:r for r in design()}
PRIMARY=('api_first','api_confirmed','cri_first','cri_confirmed')
LINUX=('linux_initial','linux_global')
TWO=('t0','state')
EFFECTS={'grace':[-.5,.5,-.5,.5],'pid1':[-.5,-.5,.5,.5],'interaction':[1,-1,-1,1]}
END=PRIMARY+LINUX
def restrict(t,h=60*NS):
    a,b=t
    return [min(a,h),h if b is None else min(b,h)]
def compact(entry,result):
    must(entry==PLAN.get(entry['id']) and result['validation']['matched'],'unverified')
    must(result['series']==entry['serie'] and result['block']==entry['block'] and
         result['profile']==entry['profile'] and result['complete'],'wrong plan')
    events=result['v30']['events']
    t0=result['timing_ns']['t0']
    views=result['observers']
    cri=result['v30']['cri_both'] or {}
    app=result['v30']['application']
    cpu=result['v30']['cpu']
    after=Counter((k,r['kind']) for r in cpu['positive_deltas'] for k in r['after'])
    ep=[r for r in result['episodes'] if r['probe']=='linux']
    known=max([r['last_observed_ns'][0] for r in ep]+[t0[1]])
    global_stop=result['global_stop']['cessation']
    points=dict(api_first=views['api']['first'],api_confirmed=views['api']['confirmed'],
        cri_first=cri.get('first'),cri_confirmed=cri.get('confirmed'),
        linux_initial=views['initial_stop']['cessation'],linux_global=global_stop)
    state=events.get('state_ns')
    measurement={name+'_'+origin:split(point,anchor) for name,point in points.items()
                 for origin,anchor in [('t0',t0),('state',state),('get',result['timing_ns']['state_outer_interval'])]}
    presence={}
    for channel in ('api','cri'):
        conf=points[channel+'_confirmed']
        presence[channel]=None if not conf else [role for role,initial in [('initial',True),('replacement',False)]
            if any(r['initial']==initial and r['last_observed_ns'][0]>conf[1] for r in ep)]
    survival_band=measurement['linux_global_t0'] or [known-t0[1],None]
    measurement['restricted_global_t0']=restrict(survival_band)
    actions=events.get('all_actions',[])
    def first(verb):
        all_calls=[x for x in actions if x['method']==verb]
        if all_calls:
            e=min(all_calls,key=lambda e:e['start_clock_mono_ns'])
            return [e['start_ns'],e['headers_ns']]
    check=events.get('first_verified')
    write=events.get('put')
    def stamp(record):
        if not record:return None
        span=record['mono_ns']-record['before_ns']
        must(span>=0,'stage clock')
        return [record['utc_ns']-span,record['utc_ns']+span]
    chain_metrics=[]
    for item in events['reconciliations']:
        q=item['request']
        d=item['decision']
        chain_metrics.append(dict(verified=item['verified_this_reconcile'],decision_ns=split(stamp(d),t0),
            request_ns=split(stamp(q),t0),reply_ns=split(stamp(item['response']),t0),
            retry=bool(item['retry']),outcome=item['result'],
            actions=[dict(method=x['method'],code=x['code'],when_ns=split([x['start_ns'],x['headers_ns']],t0))
                     for x in item['actions']]))
    marks=dict(signed=events['signature_ns'],fsync=events['durable_ns'],available=events['observer_ns'],
          entry=stamp(check and check['entry']),cache=stamp(check and check['cache']),source_get=check and check['received_ns'],
          verified=stamp(check and check['verified']),decision=stamp(write and write['decision']),
          apply=stamp(events.get('apply')),patch=first('PATCH'),eviction=first('POST'),
          state=state,persistence=events.get('first_seen_ns'))
    marks={k:split(v,t0) for k,v in marks.items()}
    phases={f'{v}_{m}':partition(measurement[v+'_t0'],marks[m],t0[1]-t0[0])
            for v in END for m in ['verified','decision','patch','eviction','state']
            if measurement[v+'_t0'] and marks[m] and measurement[v+'_t0'][0]>0}
    follow=result['followup']
    return dict(id=entry['id'],status=result['status'],censored=not bool(global_stop),
        unbound=len(follow['unbound']),coverage=follow['covered'],armed_again=follow['rearmed'],
        views_met=sum(v['met'] for v in follow['streams'].values()),
        quality={k.split('/')[0]+('2' if k.endswith('worker2') else '1' if k.endswith('worker') else ''):
                     {i:len(v[i]) for i in ['gaps','invalid','returns']} for k,v in follow['streams'].items()},
        status_source=events['status_attribution'],conflicts=events['status_409'],
        audit_matched=len(events.get('audit_matched',[])),audit_n=events.get('audit_n',0),
        action_codes=[(x['method'],x['code']) for x in actions],
        replacement_uids=len(views['replacement_uids']),replacement_cids=len(views['replacement_cids']),
        linux_presence_after=presence,post_cpu_counts={k+'_'+v:n for (k,v),n in after.items()},
        cpu_available=cpu['observed'],cpu_positive_deltas=cpu['positive_deltas'],
        clock_spread_ns=events['clock_spread_ns'],pid_reuse_count=cpu['reused_pid_numbers'],
        http_attempts=app.get('attempts'),http_ok=app['success'],
        http_after=dict(Counter(k for v in app.get('responses',[]) for k in v['after'])),
        global_survival_ns=survival_band,transitions=chain_metrics,phases=phases,events_ns=marks,measurements_ns=measurement)

def linear(values,weights):
    must(len(values)==len(weights),'contrast size')
    if not all(values):return None
    return [sum(c*v[i if c>=0 else 1-i] for v,c in zip(values,weights)) for i in [0,1]]
def inference(bounds,planned,draws=10000):
    """Manquants (y compris les censures) et intervalles recouvrant zéro contre le rejet."""
    known=[x for x in bounds if x]
    n=len(known)
    neg=sum(v[1]<0 for v in known)
    pos=sum(v[0]>0 for v in known)
    p=min(1.,2*sum(math.comb(planned,i) for i in range(max(neg,pos),planned+1))/2**planned)
    ci=None
    if n>=2:
        rng=random.Random(SEED)
        draws_by_block=[tuple(median(col) for col in zip(*rng.choices(known,k=n))) for _ in range(draws)]
        ci=[quantiles(v,n=40,method='inclusive')[j]/NS for v,j in zip(zip(*draws_by_block),[0,-1])]
    return dict(planned=planned,known=n,negative=neg,positive=pos,undecided=n-neg-pos,
          missing=planned-n,observed_only_median_s=[median(v)/NS for v in zip(*known)] or None,
          descriptive_ci95_s=ci,p=p)

def holm(family):
    level=0.
    for i,r in enumerate(sorted(family,key=lambda z:z['p'])):
        level=max(level,min(1.,(len(family)-i)*r['p']))
        r['holm']=level
    return family

def analyze(rows):
    by=defaultdict(dict)
    seen=set()
    survival_groups=defaultdict(list)
    for x in rows:
        ident=x['id']
        must(ident in PLAN and ident not in seen,'duplicate or foreign trial')
        seen.add(ident)
        e=PLAN[ident]
        if e['phase']!='main':continue
        must(x['status'] in {'ok','failed','censored'},'invalid trial in analysis')
        by[e['serie'],e['block']][e['profile']]=x['measurements_ns']
        survival_groups[e['serie'],e['profile']].append(x['global_survival_ns'])
    families={}
    curves={}
    for (serie,profile),vs in survival_groups.items():
        curve,rmst=survival(vs,60*NS)
        curves[serie+'_'+profile]=dict(n=len(vs),rmst60_ns=rmst,survival=curve)
    for serie,n in [('triplet',30),('factoriel',24)]:
        def make(effects,keys):
            fam=[]
            for effect,coef in effects.items():
                profiles=['default','grace0','sigterm','trap0'] if serie=='factoriel' else ['grace0','sigterm']
                for metric in keys:
                    values=[]
                    for i in range(1,n+1):
                        block=by.get((serie,i),{})
                        if len(block)!=(4 if serie=='factoriel' else 3):continue
                        values.append(linear([block[profile][metric] for profile in profiles],coef))
                    fam.append(dict(metric=metric,effect=effect,**inference(values,n)))
            return holm(fam)
        methods={'grace0_minus_sigterm':[1,-1]} if serie=='triplet' else EFFECTS
        if serie=='triplet':
            for family,measures in [('main8',PRIMARY),('linux4',LINUX)]:
                families[family]=make(methods,[m+'_'+o for m in measures for o in TWO])
            families['get4']=make(methods,[m+'_get' for m in PRIMARY])
        else:
            families['factor12']=make(methods,[k+'_t0' for k in
                ('api_confirmed','cri_confirmed','linux_initial','restricted_global')])
    return dict(records=len(rows),main=sum(PLAN[x]['phase']=='main' for x in seen),
        final=all(e['id'] in seen for e in PLAN.values() if e['phase']=='main'),
        survival=curves,contrasts=families)
if __name__=='__main__':
    data=[json.loads(s) for s in Path(sys.argv[1]).read_text().splitlines()]
    with Path(sys.argv[2]).open('x') as out:json.dump(analyze(data),out,sort_keys=True,allow_nan=False)
