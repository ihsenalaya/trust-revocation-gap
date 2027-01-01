"""One controller clock, relative times. Reconcile worker occupancy with the source gate."""
import argparse
import base64
import csv
import gzip
import json
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay
from replay import need

M=10**6
def project(work,doc):
    run=doc['run']
    paths=[list((work/f'copy{i}'/'a88'/run).glob('*/evidence.json.gz')) for i in [0,1]]
    need([len(p) for p in paths]==[1,1],'archive')
    raw=paths[0][0].read_bytes()
    need(raw==paths[1][0].read_bytes() and
         replay.hashlib.sha256(raw).hexdigest()==doc['arms'][0]['archive_sha256'],'replicas')
    files=json.loads(gzip.decompress(raw),object_pairs_hook=replay.unique)['files']
    def lines(suffix):
        v,=[v for k,v in files.items() if k.endswith(suffix)]
        return [json.loads(l,object_pairs_hook=replay.unique) for l in
                base64.b64decode(v,validate=True).splitlines() if l.strip()]
    multi=lines('multi.jsonl')
    calls=lines('-collector.jsonl')
    links={r['request_id']:r for r in calls}
    need(len(links)==len(calls),'duplicate call')
    starts={r['request_id']:r for r in multi if r['event']=='trg31_multi_dispatch'}
    end={r['request_id']:r for r in multi if r['event']=='trg31_multi_end'}
    src=[r for r in multi if r['event']=='trg31_multi_source']
    need(len(src)==len(calls)==len(starts)==len(end)==doc['arms'][0]['reads'],'coverage')
    origin=min(r['start_ns'] for r in starts.values())
    for r in src:
        k=r['request_id']
        s,e,c=starts.pop(k),end.pop(k),links.pop(r['collector_id'])
        need(s['slot']==e['slot']==r['slot'] and s['class']==e['class'] and
             s['start_ns']==e['start_ns'] and s['wait_ns']>=0 and
             s['attempt']==1 and e['source_calls']==1 and e['result']=='ok' and
             r['code']==200 and not c['failed'],'integrity')
        yield dict(priority=s['class'],slot=s['slot'],seq=r['call'],wait=s['wait_ns'],due=s['due_ns']-origin,
                   dispatch=s['start_ns']-origin,collector=c['start_ns']-origin,
                   grant=r['grant_ns']-origin,headers=r['end_headers']['utc_ns']-origin,
                   end=e['end_ns']-origin)

def measure(rows,doc):
    last={}
    eligible_after_due=dispatched_before_lower=0
    prev=-1
    need(len(rows)==doc['arms'][0]['reads'],'source count')
    for x in rows:
        k=x['slot']
        p=x['priority']
        need(0<=k<12 and p==('High','Medium','Low')[k//4],'class')
        ts=[x[f] for f in ('dispatch','collector','grant','headers','end')]
        need(prev<=ts[0] and ts==sorted(ts) and x['due']<=ts[0],'single worker timeline')
        prev=ts[-1]
        old=last.get(k)
        need(x['seq']==(old['seq']+1 if old else 1),'order')
        if old:
            need(x['due']==old['dispatch']+{'High':5000,'Medium':6025,'Low':8610}[p]*M,'period')
            if p=='Low':
                # The limiter stamps its next window between the prior
                # grant and response-header record. These are bounds, not
                # an extra source of authority or a new acceptance threshold.
                lower=old['grant']+(8600-50)*M
                eligible_after_due+=int(x['due']<lower)
                dispatched_before_lower+=int(x['dispatch']<lower)
        last[k]=x
    need(len(last)==12,'targets')
    # Match the precise edge selection of the native P5 reader. The raw
    # tail can contain another full High round after the first right edge.
    root=replay.H if doc['arms'][0]['arm']=='A88H' else HERE
    with (root/('gets-'+doc['block']+'.csv')).open() as f:
        get=list(csv.DictReader(f))
    need(len(get)==len(rows),'GET correspondence')
    slots={}
    for x,g in zip(rows,get):
        need(g['slot']==x['priority'].lower()+'-'+str(x['slot']%4+1),'GET slot')
        if int(g['corroborated']):
            slots.setdefault(x['slot'],[]).append((int(g['end_ns']),x))
    edges=[]
    for group in slots.values():
        nominal=[x for t,x in group if 0<t<72*10**9]
        right=[x for t,x in group if t>=72*10**9]
        edges.extend(nominal+right[:1])
    medium=[x for x in rows if x['priority']=='Medium' and x['seq']>1]
    low=[x for x in rows if x['priority']=='Low' and x['seq']>1]
    overlap=[]
    for l in low:
        for m in medium:
            ns=min(m['dispatch'],l['grant'])-max(m['due'],l['collector'])
            if ns>0:overlap.append((m['slot'],m['seq'],ns))
    for level in ('High','Medium','Low'):
        selected=[x for x in edges if x['priority']==level]
        timing=replay.intervals(doc['arms'][0],level)
        need(len(selected)==timing['n'] and sum(x['wait'] for x in selected)==timing['wait_ns']['sum'],
             'queue and reader correspondence')
    return dict(block=doc['block'],arm=doc['arms'][0]['arm'],medium_intervals=len(medium),
                medium_wait_ms=sum(x['wait'] for x in medium)/M,
                max_clock_difference_ns=max(abs(x['dispatch']-x['due']-x['wait']) for x in rows),
                medium_overlapping=len(set(t[:2] for t in overlap)),
                medium_wait_overlapping_low_ms=sum(t[-1] for t in overlap)/M,
                low_intervals=len(low),low_due_before_floor=eligible_after_due,
                low_dispatched_before_floor=dispatched_before_lower,
                low_collector_to_grant_ms=sum(x['grant']-x['collector'] for x in low)/M)

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--work',type=Path)
    cli.add_argument('--block',choices=replay.REF)
    cli.add_argument('--version',choices=('H','I'))
    cli.add_argument('--generate',action='store_true')
    a=cli.parse_args()
    output=[]
    for b in ([a.block] if a.block else replay.REF):
        for v in ([a.version] if a.version else ('H','I')):
            root=replay.H if v=='H' else HERE
            doc=json.loads((root/'proof'/(b+'.json')).read_bytes(),object_pairs_hook=replay.unique)
            (replay.previous if v=='H' else replay.candidate()).checked(b,doc,set())
            dst=HERE/('queue-'+b+'-'+v+'.csv')
            if a.work:
                work=a.work/('ah39' if v=='H' else 'ai40')
                replay.deliver(dst,replay.table(list(project(work,doc))),a.generate)
            with dst.open() as f:
                rows=[{k:(v if k=='priority' else int(v)) for k,v in x.items()} for x in csv.DictReader(f)]
            output.append(measure(rows,doc))
    print(replay.table(output).decode(),end='')
    if not a.version and not a.block:
        replay.deliver(HERE/'queue.csv',replay.table(output),a.generate)
