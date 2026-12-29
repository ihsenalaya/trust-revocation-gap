"""Static register for the closed release. Absence of field runs is deliberate and never success."""
import csv,hashlib,io,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def read(n):return json.loads((ROOT/n).read_bytes())
def csv_table(rows):
    f=io.StringIO()
    w=csv.writer(f,lineterminator='\n')
    w.writerows(rows)
    return f.getvalue()
def tables():
    source=list(csv.DictReader((ROOT/'plans/order.csv').read_text().splitlines()))
    if len(source)!=34 or len({o['id']for o in source})!=34 or any(o['status']!='NOT_RUN'for o in source):
        raise ValueError('release plan drift')
    host=read('checks/host.json')
    target=read('checks/target.json')
    if target['admitted'] or host['candidate_count']or target['matched']!=12 or target['total']!=14:raise ValueError('admission drift')
    field=[]
    props=('decision','protection','switch','https','validation','isolation','green')
    for o in source:
        field.append(dict(id=o['id'],arm=o['arm'],stratum=o['stratum'],attempts=0,qualified=False,
             reason='NO_AUTHORIZED_DISPOSABLE_TARGET',files=['checks/host.json','checks/target.json'],
             results={k:'NOT_RUN'for k in props},times_ns=dict(protection=None,switch=None,isolation=None)))
    local=[['condition','run','s','planned','ok','connections','witness','witness_ok','p50_ms','p95_ms','p99_ms','max_ms','beats','max_pause_ms','verdict']]
    seen=set()
    for p in sorted((ROOT/'runs').iterdir()):
        d=json.loads((p/'results/summary.json').read_bytes())
        q=json.loads((p/'quality.json').read_bytes())
        if not (p.name==d['run'] and q['not_in_main'] and d['mode']not in seen and d['scope']=='loopback-relays-no-kubernetes'):raise ValueError(p.name)
        seen.add(d['mode'])
        x=d['stats']['main']['scheduled']
        local.append([d['mode'],p.name,d['duration_s'],d['main'],d['main_ok'],d['clients'],d['witness'],d['witness_ok'],
            *[x[k]for k in ('p50_ms','p95_ms','p99_ms','max_ms')],d['long_beats'],
            d['pauses_ns']['generator']/1e6 if 'generator'in d['pauses_ns']else '',d['verdict']])
    if len(local)!=5:raise ValueError('expected four separate loopback runs')
    arms=[['stratum','arm','planned','executed','qualified','pass','fail','inconclusive','not_run','pairs','delta_E_R','ci95']]
    for group in ('pilot','nominal','cold','control'):
        for arm in ('R','E'):
            n=sum(t['arm']==arm and t['stratum']==group for t in field)
            if n:arms.append([group,arm,n,0,0,0,0,0,n,0,'NA','NA'])
    return {'checks/field.json':json.dumps(field,indent=2)+'\n','checks/arms.csv':csv_table(arms),'checks/local/traffic.csv':csv_table(local)}
if __name__=='__main__':
    for name,val in tables().items():
        if sys.argv[1:]==['--init']:(ROOT/name).open('x').write(val)
        if (ROOT/name).read_bytes()!=val.encode():raise ValueError(name)
    print('Local register verified. Field 0/34, qualified nominal pairs 0/10. No estimate.')
    sys.exit(2)
