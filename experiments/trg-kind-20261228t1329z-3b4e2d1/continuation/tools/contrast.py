"""Exploratory paired sensitivity to measurement failures and multiplicity, calculated offline."""
import math,json,statistics,collections
from pathlib import Path
C=Path(__file__).resolve().parents[1]
def sign(intervals):
    neg=sum(v[1]<0 for v in intervals)
    pos=sum(v[0]>0 for v in intervals)
    n=len(intervals)
    # Choose the sign allocation of unresolved comparisons least favorable to rejection.
    k=min(n//2,n-max(neg,pos))
    return dict(n=n,negative=neg,positive=pos,ambiguous=n-neg-pos,
                worst_sign_p=min(1.,2*sum(math.comb(n,i) for i in range(k+1))/(2**n)) if n else None,
                median_s=[statistics.median(v[i] for v in intervals) for i in (0,1)] if n else None)
def paired(p14,reg):
    table=[]
    first={r['plan']['block'] for r in reg if r['stage']=='main' and r['plan']['exp']=='p4' and
           not r['first'] and r['plan']['profile'] in ['grace0','sigterm']}
    for group in ('main_first','including_recovered'):
        rows=[]
        for origin in ('t0','state'):
            for metric in ('api_first','api_confirmed','cri_first','cri_confirmed'):
                key=metric+'_minus_'+origin
                effects=p14['paired'][key]['effects_s']
                intervals=[v for b,v in effects.items() if v is not None and (group!='main_first' or int(b) not in first)]
                rows.append(dict(group=group,metric=key,**sign(intervals)))
        last=0
        for i,r in enumerate(sorted(rows,key=lambda x:x['worst_sign_p'] if x['worst_sign_p'] is not None else 1)):
            last=max(last,min(1.,(len(rows)-i)*(r['worst_sign_p'] if r['worst_sign_p'] is not None else 1)))
            r['holm_p']=last if r['n'] else None
        table+=rows
    return table
def progress(plan,reg):
    starts=collections.defaultdict(list)
    for r in reg:
        if r['stage']=='main':starts[r['trial']].append(r)
    panel=collections.defaultdict(list)
    for t in plan['main']:
        key=t['exp'],t['block']
        if t['exp']=='p5':key=t['exp'],t['pair']['pair_id']
        panel[key].append(t['id'])
    return [dict(experiment=x,block=b,planned=len(ids),started=sum(bool(starts[t]) for t in ids),
        completed=sum(any(r['status'] in {'ok','censored','failed'} for r in starts[t]) for t in ids),
        invalid=sum(r['status']=='invalid' for t in ids for r in starts[t]),
        failed=sum(r['status']=='failed' for t in ids for r in starts[t]),
        trials=ids) for (x,b),ids in panel.items()]
def write(d,plan,reg):
    from src import results
    p=results.readj(d/'p14.json')
    results.table(d,'p4-sign',paired(p,reg))
    results.table(d,'blocks',progress(plan,reg))
if __name__=='__main__':
    import sys
    sys.path.insert(0,str(C))
    from src import results
    from tools.replay import target
    plan=results.readj(C/'protocol.yaml')
    write(target(sys.argv[1]),plan,results.ledger(plan))
