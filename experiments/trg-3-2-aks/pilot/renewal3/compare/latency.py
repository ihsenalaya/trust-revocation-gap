"""Lectures et chevauchements du journal. Les temps monotones sont relatifs au premier CAS."""
import argparse
import base64
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import compare as c
import detail

STEPS=('journal','ata','decision','anchor','decision_again','anchor_again','journal_again')


def project(directory,n):
    import importlib.util
    spec=importlib.util.spec_from_file_location('extract32',c.HERE/'project.py')
    p=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(p)
    s=c.get(n)[0]
    detail.get(n)
    cap=directory/'reassembled/capture'
    verified,pin=p.private(directory,n,[s['source_sha256'],c.digest((directory/'reassembled/capture.tgz').read_bytes())],
        [s['prefix_sha256'],c.digest((directory/'prefix.json').read_bytes())],
        'replayed120.json' if n<11 else 'replayed-live.json')
    c.need(pin==s['receipt_sha256'],'signed replay changed')
    run=s['run']
    origin=json.loads((cap/'plan.json').read_bytes())['start_ns']
    gens=c.tab((c.HERE/f'D{n:02d}'/'generations.csv').read_bytes())
    rows={e['generation']:e for e in p.logs(cap,'controller') if e['event']=='trg32_journal_commit'}
    events=[json.loads(base64.b64decode(r['payload'],validate=True)) for r in p.logs(cap,'agent')]
    cas=[]
    zero=rows[gens[0]['generation']]['pre'][0]
    for g in gens:
        e=rows[g['generation']]
        c.need(e['pre'][1]-origin==g['pre_ns'] and e['post'][1]-origin==g['post_ns'],'CAS disagreement')
        if g['under_traffic']:
            cas.append(dict(run=run,generation=e['generation'],lo=e['pre'][0]-zero,hi=e['post'][2]-zero))
    windows=[]
    gets=[]
    for i,e in enumerate(events):
        if not (s['start_window_ns']+c.EPS<e['utc_ns']-origin<s['decision_ns']-c.EPS):continue
        seq=e['seq']
        c.need(i and seq==events[i-1]['seq']+1,'agent gap')
        trace=e.get('read32')
        interval=lambda a:(a['requested_mono_ns'],a['received_mono_ns'])
        fresh=interval(e)!=interval(events[i-1])
        begin=end=None
        kind='held'
        if fresh:
            begin,end=interval(e)
            c.need(0<begin<=end<=e['active_hi_ns'] and e['updated'],'invalid decision trace')
            kind='granted' if e['allow'] else 'pending' if e['pending'] else 'other'
            if n>10 and e['generation']==gens[0]['excluded_generation']:kind='restoration'
        if trace:
            for j,g in enumerate(trace['gets']):
                c.need(g['step']==STEPS[j] and trace['start_ns']<=g['before_ns']<=g['after_ns']<=trace['end_ns'],'GET order')
                gets.append(dict(run=run,seq=seq,step=g['step'],ok=int(g['ok']),lo=g['before_ns']-zero,hi=g['after_ns']-zero))
            if not fresh:
                begin,end=trace['start_ns'],trace['end_ns']
                kind='unavailable' if e['reason']=='decision_unavailable' else 'partial'
        # UTC modulo one second inferred from this signed event only.
        phase=None if begin is None else (e['utc_ns']-e['mono_hi_ns']+begin)%c.NS
        windows.append(dict(run=run,seq=seq,generation=e['generation'],kind=kind,
            lo=None if begin is None else begin-zero,hi=None if end is None else end-zero,
            phase_ns=phase,get_count=len(trace['gets']) if trace else None))
    files={'cas.csv':c.encode(cas),'reads.csv':c.encode(windows)}
    if gets:files['gets.csv']=c.encode(gets)
    analyze(n,files)
    c.seal(c.HERE/f'T{n:02d}',files)


def intersects(x,y):
    return x['lo']<=y['hi'] and x['hi']>=y['lo']


def stats(obs):
    a=sorted(obs)
    if not a:return dict(n=0,minimum=None,median=None,p95=None,p99=None,maximum=None)
    def q(k):return a[(k*len(a)+99)//100-1]
    return dict(n=len(a),minimum=a[0],median=q(50),p95=q(95),p99=q(99),maximum=a[-1])


def analyze(n,files):
    s=c.get(n)[0]
    goal=detail.get(n)[0]
    run=s['run']
    cass=c.tab(files['cas.csv'])
    windows=c.tab(files['reads.csv'])
    gets=c.tab(files.get('gets.csv',b'run,seq\n'))
    c.need(set(files)==({'reads.csv','cas.csv','gets.csv'} if gets else {'reads.csv','cas.csv'}),'scope')
    c.need(all(z['run']==run for z in windows+cass+gets),'run')
    c.need([z['generation'] for z in cass]==[g['generation'] for g in c.tab((c.HERE/f'D{n:02d}'/'generations.csv').read_bytes())
           if g['under_traffic']],'CAS projection')
    c.need(len(windows)==s['samples'] and [x['seq'] for x in windows]==list(range(windows[0]['seq'],windows[0]['seq']+len(windows))),'observations')
    trace=[z for z in windows if z['kind']!='held']
    grants=[z for z in trace if z['kind']=='granted']
    c.need(len({z['generation'] for z in grants}&{z['generation'] for z in cass})==goal['confirmed'],'trusted counts')
    c.need(all(0<=z['hi']-z['lo']<10*c.NS and abs(z['lo'])<300*c.NS for z in cass+trace+gets),'timings')
    for x in windows:
        c.need(x['kind'] in ('granted','held','unavailable','other','partial','pending','restoration'),'class')
        if x['kind']=='held':
            c.need(all(x[v] is None for v in ('lo','hi','phase_ns','get_count')),'reused bounds')
        else:c.need(0<=x['phase_ns']<c.NS,'phase')
        obs=[z for z in gets if z['seq']==x['seq']]
        c.need(len(obs)==(x['get_count'] or 0) and [z['step'] for z in obs]==list(STEPS[:len(obs)])
               and all(z['ok'] in (0,1) for z in obs),'observed calls')
    c.need(len(gets)==sum(z['get_count'] or 0 for z in windows),'GET sum')
    rows=[]
    def record(metric,values,observations=None):
        k=None if observations is None else sum(any(intersects(z,u) for u in cass) for z in observations)
        touched=None if observations is None else sum(any(intersects(z,u) for z in observations) for u in cass)
        rows.append(dict(run=run,observations=len(windows),unmeasured_windows=len(windows)-len(trace),
            windows_with_GETs=sum(bool(w['get_count']) for w in windows),metric=metric,**stats(values),overlaps=k,CAS_touched=touched))
    record('journal_CAS',[v['hi']-v['lo'] for v in cass])
    for key,group in [('available_windows',trace),('renewal_allow',grants),
                      ('pending',[z for z in trace if z['kind']=='pending']),
                      ('unavailable',[z for z in trace if z['kind']=='unavailable']),
                      ('GET',gets)]:
        record(key,[v['hi']-v['lo'] for v in group],group if group else None)
    record('renewal_read_phase',[z['phase_ns'] for z in grants])
    record('CAS_end_to_granted_read',[z['lo']-v['hi'] for v in cass for z in grants if z['generation']==v['generation']])
    return rows


def review(stop):
    rows=[]
    for n in range(9,stop+1):
        path=c.HERE/f'T{n:02d}'
        c.need(path.is_dir() and (path/'SHA256SUMS').is_file(),'timing projection missing')
        files={p.name:p.read_bytes() for p in path.glob('*.csv')}
        c.seal(path,files)
        rows.extend(analyze(n,files))
    return c.encode(rows)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__)
    mode=a.add_mutually_exclusive_group(required=True)
    mode.add_argument('--private',type=Path)
    mode.add_argument('--through',type=int,choices=(11,12))
    args=a.parse_args()
    if args.private:
        n,=[n for n in c.NODE if args.private.name==f'trg32-pilot-c-{n:02d}-run']
        project(args.private,n)
        print(f'C{n:02d} checked')
    else:
        text=review(args.through)
        path=c.HERE/('latency-A.csv' if args.through==11 else 'latency-AB.csv')
        if not path.exists():
            with path.open('xb') as f:f.write(text)
        c.need(path.read_bytes()==text,'inconsistent latency projection')
        print(c.digest(text))
