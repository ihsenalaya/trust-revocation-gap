"""Post hoc lower bound: timestamped presence demonstrating activity later than a confirmation."""
from pathlib import Path
import sys,collections,random,statistics,json
C=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(C))
from src import results
from src.lab import ok

def write(d,trials):
    rows=[]
    for r in results.readj(d/'p14-trials.json'):
        for view in ('api','cri'):
            bound=r['observers'][view]['confirmed']
            procs=r['processes']
            ok(procs and bound,'missing observations')
            proc=max(procs,key=lambda p:p['last_presence_ns'][0])
            gap=(proc['last_presence_ns'][0]-bound[1])/1e9
            rows.append(dict(attempt=r['attempt'],block=r['block'],profile=r['profile'],long=r['long'],view=view,
                first_attempt=not any(e['attempt']==r['attempt'] and e.get('retry_of') for e in trials),
                confirmed_ns=bound,last_presence_ns=proc['last_presence_ns'],last_event=proc['last'],uid=proc['uid'],
                cid=proc['cid'],pid=proc['pid'],start_ticks=proc['start_ticks'],role=proc['role'],host=proc['host'],
                global_exit_confirmed=bool(r['global_stop']['cessation']),strictly_later=gap>0,
                guaranteed_delay_s=gap if gap>0 else None))
    groups=[]
    for long in (False,True):
        for view in ('api','cri'):
            for first in (False,True):
                group=[x for x in rows if x['long']==long and x['view']==view and (not first or x['first_attempt'])]
                by=collections.defaultdict(list)
                for x in group:by[x['block']].append(x['strictly_later'])
                rng=random.Random(20261227)
                draws=[]
                for _ in range(10000):
                    sample=[v for vs in rng.choices(list(by.values()),k=len(by)) for v in vs]
                    draws.append(sum(sample)/len(sample))
                draws.sort()
                groups.append(dict(long=long,view=view,first_only=first,trials=len(group),blocks=len(by),
                    later=sum(x['strictly_later'] for x in group),later_without_global_exit=sum(x['strictly_later'] and not x['global_exit_confirmed'] for x in group),
                    proportion_bootstrap95=[draws[249],draws[9749]]))
    results.table(d,'p1-presence',rows)
    results.dump(d,'p1-presence',groups)
if __name__=='__main__':
    from tools.replay import target
    write(target(sys.argv[1]),results.ledger(results.readj(C/'protocol.yaml')))
