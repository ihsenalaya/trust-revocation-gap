"""Replay each instrument from primary traces. Never write into a source directory."""
from pathlib import Path
from collections import Counter,defaultdict
import argparse, csv, hashlib, json, statistics, sys
from . import lab,p14,p14_replay,p14_audit,p3_analysis,p5_replay,p5
from .lab import ROOT,ok
EXIT={'ok','failed','censored'}
def readj(p):
    ok(p.resolve()==p and p.is_relative_to(ROOT),'linked input')
    return json.loads(p.read_text(encoding='utf-8-sig'))
def dump(dest,name,obj):
    file=dest/(name+'.json')
    with file.open('x') as out:json.dump(obj,out,sort_keys=True,ensure_ascii=False,indent=1,allow_nan=False)
def table(dest,name,rows):
    keys=list(dict.fromkeys(k for row in rows for k in row))
    with (dest/(name+'.csv')).open('x',encoding='utf-8',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=keys)
        writer.writeheader()
        for row in rows:writer.writerow({k:json.dumps(v,ensure_ascii=False,sort_keys=True) if isinstance(v,(list,dict)) else v for k,v in row.items()})
def ledger(plan):
    events=[json.loads(line) for line in lab.J.read_text().splitlines()]
    ok(len({x['event'] for x in events})==len(events),'event collision')
    begins,clean,seen,owned={},{},{},{}
    for r in events:
        ok(r['campaign']==lab.C and r['utc'].endswith('Z'),'foreign campaign')
        if r['tag']=='clean':
            ok(r['namespace'] in owned and owned[r['namespace']]==r['uid'],'foreign cleanup')
            clean[r['namespace']]=r['uid']
            continue
        a=r['attempt'];alias=(r['stage'],r['trial'])
        if r['tag']=='start':
            ok(a not in begins and r.get('retry_of')==seen.get(alias),'attempt identity')
            begins[a]=dict(r,status='interrupted',first=alias not in seen)
            seen[alias]=a
        elif r['tag']=='owned':
            ok(a in begins and r['namespace'] not in owned,'namespace collision')
            owned[r['namespace']]=r['uid']
        elif r['tag']=='end':
            start=begins[a]
            ok(start['namespace']==r['namespace'] and start['plan']==r['plan'] and
               start['protocol']==r['protocol'] and start['mono_ns']<r['mono_ns'] and
               start['status']=='interrupted','receipt mismatch')
            start.update(status=r['status'],duration_s=(r['mono_ns']-start['mono_ns'])/1e9,error=r.get('error'))
    for a,r in begins.items():
        r['clean']=r['namespace'] in clean
        if r['stage']=='main':
            ok(r['plan'] in plan['main'],'plan mismatch')
        if r['status'] in EXIT:
            ok(r['clean'] and (ROOT/'logs'/(a+'-result.jsonl')).is_file(),'missing receipt or cleanup')
    from .versions import audit
    audit([r for r in begins.values() if r['stage']=='main'],full=True)
    return list(begins.values())
def cell(t):
    x=t['exp']
    if x=='p4':return 'P4+P1/'+t['profile']
    if x=='p1':return 'P1/long'
    if x=='p3':return f"P3/{t['size']}/{t['workers']}"
    if x=='p5':return f"P5/{t['pair']['budget_cpm']}/{t['strategy']}"
    if x=='p2':return f"P2/{t['arm']}/{t['placement']}"
    return x
def counts(plans,rows):
    goals=Counter(cell(t) for t in plans)
    out=[]
    for group in sorted(goals):
        calls=[r for r in rows if cell(r['plan'])==group]
        started={r['trial'] for r in calls}
        done={r['trial'] for r in calls if r['status'] in EXIT}
        statuses=Counter(r['status'] for r in calls)
        ok(len(started)<=goals[group] and len(done)==sum(statuses[x] for x in EXIT),'denominator')
        out.append(dict(cell=group,planned=goals[group],launched=len(started),attempts=len(calls),
             completed=len(done),ok=statuses['ok'],invalid_attempts=statuses['invalid'],
             censored=statuses['censored'],failed_scientific=statuses['failed'],
             interrupted=statuses['interrupted'],unrun=goals[group]-len(started)))
    return out
def generic_row(r):
    return dict(stage=r['stage'],cell=cell(r['plan']),trial=r['trial'],attempt=r['attempt'],retry_of=r.get('retry_of'),namespace=r['namespace'],status=r['status'],error=r.get('error'),utc=r['utc'],duration_s=r.get('duration_s'),clean=r['clean'],protocol=r['protocol'])
def separate_check(row):
    # Independent end-to-end signature count, versions and source paths per completed unit.
    root=ROOT/('raw' if row['stage']=='main' else 'pilots')/row['attempt']
    f=root/'source/evidence_log.jsonl'
    ok(f.resolve()==f,'linked source')
    records=[json.loads(line) for line in f.read_text().splitlines()]
    t=row['plan']
    population={'p1':1,'p4':1,'p5':12,'p3':t.get('size')}[t['exp']]
    subjects=defaultdict(list)
    for record in records:
        st=record['statement']
        subjects[st['subject']].append((st['version'],st['status']))
    expected=[(1,'trusted')] if row['stage']=='calibration' else [(1,'trusted'),(2,'revoked')]
    ok(len(subjects)==population and all(seq==expected for seq in subjects.values()),'issuance sequences')
    return len(records)
def compute(dest,plan,draws,plots=True):
    ok(dest.is_relative_to(ROOT) and dest==dest.resolve() and dest.parent in (ROOT,ROOT/'tmp')
       and dest.name.startswith('derived'),'unsafe destination')
    dest.mkdir(exist_ok=False)
    allrows=ledger(plan)
    main=[r for r in allrows if r['stage']=='main']
    table(dest,'attempts',[generic_row(r) for r in allrows])
    pop=counts(plan['main']+[dict(t,exp='p2') for t in plan['P2']['plan']],main)
    dump(dest,'counts',pop);table(dest,'counts',pop)
    summaries,checks,aux,arms=[],[],[],[]
    verified=[]; chrono=[]
    for r in allrows:
        stage,a,x=r['stage'],r['attempt'],r['plan']['exp']
        if r['status'] not in EXIT or stage=='check':continue
        issued=separate_check(r)
        if x in ('p4','p1'):
            v=p14_replay.replay(a,stage=='pilot',True)
            ok(v['validation']['matched'] and v['status']==r['status'],'p14 replay '+a)
            if stage=='main':
                summaries.append(v)
                if v['block'] in (1,15,30) and not v['long'] and v['status']!='censored':
                    chrono.append(p14_audit.audit(a,False))
            else:
                checks.append(v)
        elif x=='p5':
            v,audit=p5_replay.replay(a)
            ok(audit['verified'] and v['complete'],'p5 replay '+a)
            aux.append(dict(stage=stage,**audit))
            if stage=='main':arms.append(v)
        verified.append(dict(attempt=a,issued=issued,stage=stage,exp=x))
    table(dest,'verified',verified)
    dump(dest,'chronologies',chrono)
    for label,rows in [('p14',summaries),('p14-pilots',checks)]:
        panel=p14_replay.panel(rows,draws=draws)
        dump(dest,label,panel)
        dump(dest,label+'-trials',rows)
        table(dest,label+'-trials',[dict(attempt=r['attempt'],profile=r['profile'],block=r['block'],long=r['long'],status=r['status'],replacements=r['observers']['replacement_uids'],**{k:([v[0]/1e9,v[1]/1e9] if v else None) for k,v in r['global_contrasts_ns'].items()}) for r in rows])
        table(dest,label+'-paired',[dict(metric=k,**v) for k,v in panel['paired'].items()])
        if label=='p14':
            sensitivity=[]
            for r in rows:
                for rule,value in r['sensitivity'].items():
                    sensitivity.append(dict(attempt=r['attempt'],rule=rule,confirmed=value['confirmed'],error=value.get('error'),**value['orders']))
            table(dest,'sensitivity',sensitivity)
    for stage in ['pilot','main']:
        p3=p3_analysis.analyze(registry=lab.J,stage=stage,plan=plan if stage=='main' else None,draws=min(draws,5000))
        name='p3' if stage=='main' else 'p3-pilots'
        dump(dest,name,p3)
        table(dest,name+'-waves',[r['wave'] for r in p3['records'] if 'wave' in r])
        table(dest,name+'-cells',[{**{k:v for k,v in c.items() if k not in ('metrics','by_horizon')},
              **{k:v['median'] for k,v in c['metrics'].items()},**{str(k)+'s':v['observed_proportion'] for k,v in c['by_horizon'].items()}} for c in p3['cells']])
    dump(dest,'p5-audit',aux)
    table(dest,'p5-audit',aux)
    sched=p5.analyze(arms,accelerated=True)
    ok(not sched['invalid'],'invalid scheduling arms')
    dump(dest,'p5',sched)
    table(dest,'p5-pairs',[dict(budget=b,**row) for b,vals in sched['budgets'].items() for row in vals['pairs']])
    if plots:
        from . import p14_plot,p3_plot,p5_plot
        figures=dest/'figures';figures.mkdir()
        def render(name,s):
            import xml.etree.ElementTree as ET
            ET.fromstring(s)
            (figures/(name+'.svg')).write_text(s,encoding='utf-8')
        render('p3',p3_plot.svg(p3))
        p5summary=p5_plot.summarize(sched)
        dump(dest,'p5-classes',p5summary)
        render('p5',p5_plot.svg(p5summary))
        render('p4',p14_plot.pairs(readj(dest/'p14.json')))
        for profile in ['grace0','sigterm','default']:
            r=next((x for x in summaries if not x['long'] and x['profile']==profile and x['status']!='censored'),None)
            if r:render('p1-'+profile,p14_plot.timeline(r))
    print(len(verified),'replayed units',len(main),'main attempts',len(chrono),'timeline checks')
if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('destination')
    ap.add_argument('--preliminary',action='store_true')
    args=ap.parse_args()
    if args.preliminary:
        from .freeze import design
        from .p2 import plan
        doc=dict(main=design(),P2=dict(plan=plan()))
    else:doc=readj(ROOT/'protocol.yaml')
    compute(ROOT/args.destination,doc,200 if args.preliminary else 10000,not args.preliminary)
