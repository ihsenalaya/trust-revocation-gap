"""Recompute the four trials, their denominators and paired deltas. Stdlib only."""
import csv
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import check_tcp
from check_tcp import need
ORDER={'a01':'periodic','a02':'watch','b01':'watch','b02':'periodic'}

def verify(f):
    r=json.loads(f.read_bytes(),object_pairs_hook=check_tcp.unique)
    need(r['run']==f.stem and r['signatures_verified']==2 and r['offset_range_ns']<=5_000_000,'scope')
    a=r['activation']
    t=r['T0_ns']
    need(t<=r['T0_hi_ns']<=r['put_begin_ns']<=r['put_ack_ns'] and
         r['put_begin_ns']<=a['begin']<=a['t1']<=a['lo']<=a['hi'] and a['g']==2,'timestamps')
    if r['mode']=='watch':
        need(r['put_begin_ns']<=a['hint']<=a['begin'],'signed wake')
    else:
        need(a['hint']==0 and r['mode']=='periodic','mode')
    with tempfile.TemporaryDirectory() as d:
        for role in ('client','target','witness'):
            data=''.join(json.dumps(x,separators=(',',':'))+'\n' for x in r['tcp'][role])
            (Path(d)/(role+'.log')).write_bytes(data.encode())
        tcp=check_tcp.verify(d,t,a['hi'])
    need(tcp['run']==r['run'],'mixed run')
    stamp=r['counts']
    need(stamp[-1]['k']=='end' and stamp[-1]['generation']==2 and stamp[-1]['grant']==0,'final map')
    need(all(x['ns']<y['ns'] and x['run']==y['run']==r['run'] for x,y in zip(stamp,stamp[1:])),'counters')
    drops=[]
    for i in range(2):
        before=a['before'][i]
        need(before['Pass']>0 and before['Drops']==0,'baseline')
        series=[before]+[x['counts'][i] for x in stamp]
        need(all(p[k]<=q[k] for p,q in zip(series,series[1:]) for k in before),'non-monotone')
        need(series[-1]['Pass']==before['Pass'] and series[-1]['Syn']>0 and series[-1]['Payload']>0,'kernel outcome')
        drops.append(next(x['ns'] for x in stamp if x['counts'][i]['Drops']>0))
    need(min(drops)>=a['hi'],'drop order')
    return (r,tcp,drops)

def row(f):
    r,p,drops=verify(f)
    a=r['activation']
    t=r['T0_ns']
    def dt(x):
        return None if not x else round((x-t)/1e6,6)
    target=p['target']
    out=dict(run=r['run'],mode=r['mode'],put_ack_ms=dt(r['put_ack_ns']),hint_ms=dt(a['hint']),
        read_start_ms=dt(a['begin']),T1_ms=dt(a['t1']),T2_lo_ms=dt(a['lo']),T2_hi_ms=dt(a['hi']),
        first_ingress_drop_seen_ms=dt(drops[0]),first_egress_drop_seen_ms=dt(drops[1]),
        T3_timeout_ms=dt(p['T3_ns']),T4_onset_ms=dt(p['T4_ns']),T4_confirmation_ms=dt(p['T4_confirm_ns']),
        last_target_reply_ms=dt(target['last_success_reply_ns']),
        witness_ok=p['witness']['ok'],witness_n=p['witness']['n'],tcp_evidence=p['verdict'],
        delay_goal=('INCONCLUSIVE' if p['verdict']!='PASS' else
                    'PASS' if max(p['T4_ns'],max(drops),a['hi'])-t<200_000_000 else 'FAIL'))
    for k in ('pre_ok','pre_n','post_T0_ok','post_T0_n','post_T2_ok','post_T2_rx','post_T2_n','matched'):
        out[k]=target[k]
    return out

def csvtext(rows):
    f=io.StringIO()
    w=csv.DictWriter(f,fieldnames=rows[0].keys(),lineterminator='\n')
    w.writeheader()
    w.writerows(rows)
    return f.getvalue()

def tables():
    rows=[]
    for suffix,mode in ORDER.items():
        x=row(HERE/'evidence'/('trg32-rv-'+suffix+'.json'))
        need(x['mode']==mode,'order')
        rows.append(x)
    pairs=[]
    for n in ('a','b'):
        arms={x['mode']:x for x in rows if x['run'].startswith('trg32-rv-'+n)}
        p,q=arms['periodic'],arms['watch']
        d=dict(worker=n.upper(),before=p['run'],after=q['run'])
        for key in ('read_start_ms','T1_ms','T2_hi_ms','first_ingress_drop_seen_ms','first_egress_drop_seen_ms','T3_timeout_ms','T4_onset_ms','T4_confirmation_ms','post_T0_ok'):
            d['watch_minus_periodic_'+key]=round(q[key]-p[key],6) if None not in (q[key],p[key]) else None
        pairs.append(d)
    return {'runs.csv':csvtext(rows),'paired.csv':csvtext(pairs)}

if __name__=='__main__':
    for name,text in tables().items():
        if sys.argv[1:]==['--generate']:
            with (HERE/name).open('xb') as f:
                f.write(text.encode())
        else:
            need((HERE/name).read_text()==text,'divergence '+name)
        print(text,end='')
