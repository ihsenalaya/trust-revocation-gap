"""Cross-check B-4 diagnostics against the two published, anonymised saturation tables."""
import csv
from collections import Counter
import hashlib
from pathlib import Path
from statistics import median
import sys

BASE=Path(__file__).resolve().parent.parent/'saturation'


def check(ok):
    if not ok:
        raise ValueError('inconsistent B evidence')


def read(path):
    with path.open(encoding='utf-8-sig',newline='') as f:
        return list(csv.DictReader(f))


def block(source,diagnostic):
    parent=BASE/(source+'.csv')
    counts=BASE/(source+'-gaps.csv')
    a=[r for r in read(parent) if r['arm']=='A88B-4']
    t=[r for r in read(counts) if r['arm']=='A88B-4']
    check([x['priority'] for x in a]==[x['priority'] for x in t]==['High','Medium','Low'])
    base=a[0]
    budget=int(source[1:])
    tau=1080//budget*10**9
    step=(60*10**9+budget-1)//budget
    for x,y in zip(a,t):
        check(x['block']==y['block']==source and y['raw_sha256']==base['archive_sha256'])
        check(x['over_tau']==y['n_late'] and x['gaps']==y['n_gaps'] and int(x['tau_s'])*10**9==tau)
    check(int(base['kubernetes_error'])==int(t[0]['expected_404'])+int(t[0]['other_errors']))
    check(int(base['source_get'])==sum(int(x['source_get_class']) for x in a))
    check(base['workers']=='4' and int(base['delay_ns'])==10**9 and base['cap_spacing_ns']==str(step))
    rows=read(diagnostic)
    check(len(rows)==sum(int(x['over_tau']) for x in a)>0)
    stages=Counter()
    slots=Counter()
    waits=[]
    edges=[]
    changes=[]
    excess=0
    for index,row in enumerate(rows,1):
        check(row['block']==source and row['arm']==base['arm'] and row['interval']==str(index))
        check(row['archive_sha256']==base['archive_sha256'] and row['priority']=='Low')
        check(row['origin_edge'] in ('0','1') and row['end_edge']=='0' and row['paired_schedule']=='1')
        ints={k:int(v) for k,v in row.items() if k.endswith('_ns')}
        check(ints['tau_ns']==tau and ints['delta_http_end_ns']>tau)
        check(ints['delta_http_end_ns']-ints['delta_http_start_ns']==ints['service_change_ns'])
        check(ints['cap_minimum_ns']==step*int(row['grant_steps']) and ints['grant_slack_ns']>=0)
        check(ints['cap_minimum_ns']+ints['grant_slack_ns']==ints['delta_grant_ns'])
        a0,a1=ints['delta_dispatch_lo_ns'],ints['delta_dispatch_hi_ns']
        check(a0<=int(a[2]['period_ns'])+ints['wait_after_due_ns']<=a1)
        if a0>tau:stage='dispatch'
        elif a1>tau:stage='dispatch_uncertain'
        elif ints['delta_grant_ns']>tau:stage='grant'
        elif ints['delta_http_start_ns']>tau:stage='http_start'
        else:stage='completion'
        check(stage==row['earliest_over_tau'])
        stages[stage]+=1
        if stage=='dispatch':waits.append(ints['wait_after_due_ns'])
        if row['origin_edge']=='1':
            check(ints['delta_http_start_ns']<=tau and ints['delta_grant_ns']<=tau)
            edges.append(ints['service_change_ns'])
        else:
            check(ints['delta_http_start_ns']>tau and ints['delta_grant_ns']>tau)
            changes.append(ints['service_change_ns'])
            slots[int(row['grant_steps'])]+=1
        excess+=ints['delta_http_end_ns']-tau
    check(excess==int(t[2]['excess_ns']) and len(edges)==int(t[2]['n_origin_edge']))
    check(sum(slots.values())==len(changes) and set(slots)<={16,17,18})
    return dict(block=source,arm=base['arm'],tau_ns=tau,low_closed=a[2]['gaps'],low_late=len(rows),
        dispatch=stages['dispatch'],grant=stages['grant'],http_start=stages['http_start'],
        completion=stages['completion'],dispatch_uncertain=stages['dispatch_uncertain'],
        dispatch_wait_median_ns=median(waits),origin_edges=len(edges),edge_service_change_min_ns=min(edges),
        edge_service_change_max_ns=max(edges),inside_late=len(changes),
        inside_grants_16=slots[16],inside_grants_17=slots[17],inside_grants_18=slots[18],
        inside_service_change_min_ns=min(changes),inside_service_change_max_ns=max(changes),
        kubernetes_total=base['kubernetes_total'],kubernetes_http_error=base['kubernetes_error'],
        expected_404=t[0]['expected_404'],other_errors=t[0]['other_errors'],counter_delta=base['counter_delta'],
        source_get=base['source_get'],between_get=base['between_get'],archive_sha256=base['archive_sha256'],
        diagnostic_sha256=hashlib.sha256(diagnostic.read_bytes()).hexdigest())


if __name__=='__main__':
    if len(sys.argv)!=3:raise ValueError('provide the two private B diagnostic files')
    rows=[block(k,Path(p)) for k,p in zip(('s120','s180'),sys.argv[1:])]
    w=csv.DictWriter(sys.stdout,fieldnames=list(rows[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(rows)
