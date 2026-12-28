"""Read-only whitelist for the documented measurement-only amendment."""
from . import lab
from .lab import ROOT,ok
import json,hashlib
V10='1e2da9ff8bfb803388e8a11055b2a68ebee89d2959298f4f29e5233265fddfb3'
V11='92a99de708975dc80814ee51ebf30a5570d218e22875632a8bdc36e3c8f718c0'
def sha(p):
    ok(p.resolve()==p and p.is_relative_to(ROOT),'linked')
    return hashlib.sha256(p.read_bytes()).hexdigest()
def audit(records,full=False):
    paths=[ROOT/'inventory/protocol-v1.0.yaml',ROOT/'protocol.yaml',ROOT/'inventory/main-v1.0.json']
    ok(sha(paths[0])==V10 and sha(paths[1])==V11,'protocol digest mismatch')
    p,q,old=[json.loads(path.read_text()) for path in paths]
    a=q.pop('amendment')
    ok(a['previous_sha256']==V10 and sha(paths[2])==a['registry_sha256'] and
       len(set(old))==len(old)==a['main_attempts_before'],'amendment')
    ok(p['inputs'].pop('src/p3.py')==sha(ROOT/'diff/p3-v1.0.py.txt') and
       q['inputs'].pop('src/p3.py')==sha(ROOT/'src/p3.py'),'instrument')
    ok(p.pop('version')=='1.0-kind' and q.pop('version')=='1.1-kind' and p==q,'design changed')
    if full:ok([r['attempt'] for r in records[:len(old)]]==old,'unexpected initial attempts')
    for r in records:
        ok(r['protocol']==(V10 if r['attempt'] in old else V11),'unexpected measurement version '+r['attempt'])

def strata(rows):
    from statistics import median
    out=[]
    for version in (V10,V11,None):
        for n in ((80,) if version else (10,20,40,80)):
            data=[x for x in rows if x['size']==n and (version is None or x['protocol']==version)]
            timing=[x for x in data if x['first']]
            usable=[x['wave'] for x in timing if 'wave' in x]
            trials=[x['wave'] for x in data if 'wave' in x]
            def middle(key):
                values=[x[key] for x in usable if x[key] is not None]
                return median(values) if values else None
            calls=[]
            for x in data:
                path=ROOT/'raw'/x['attempt']/'p3-usage.jsonl'
                if path.exists():calls.extend(map(json.loads,path.read_text().splitlines()))
            record=dict(version={V10:'1.0',V11:'1.1',None:'all'}[version],size=n,
                first=len(timing),attempts=len(data),valid_first=len(usable),valid_all=len(trials),
                failures_first=len(timing)-len(usable),stats_reads=len(calls),
                stats_unknown=sum(x['status']=='UNKNOWN' for x in calls),
                slow_stats=sum(x['end']['mono_ns']-x['start']['mono_ns']>8_000_000_000 for x in calls),
                full_convergence_n=sum(x['convergence_s'] is not None for x in usable),
                **{k:middle(k) for k in ('convergence_s','api_confirmation_median_s','spread_s','queue_mean_s','work_mean_s','sample_median_s','controller_cpu_s','controller_rss_peak_bytes')})
            for h in ('5','10','30','60'):
                observed=sum(x['rates'][h]['confirmed'] for x in usable)
                lost=n*(len(timing)-len(usable))+sum(x['rates'][h]['unknown'] for x in usable)
                record['confirmed_'+h]=observed
                record['unknown_'+h]=lost
                record['total_'+h]=n*len(timing)
                record['all_attempts_valid_confirmed_'+h]=sum(x['rates'][h]['confirmed'] for x in trials)
            out.append(record)
    return out
