"""Référence 2.5. Le même intervalle de publication s'annule dans les différences."""
import csv,hashlib,io,json,math,random,statistics,sys
from pathlib import Path
base=Path(__file__).resolve().parent
pin='e0a68b3a0595863be4fc71c2dbf455bc75fc3c3b065aa768bf6061f638c16f38'
N=10**9
def need(test):
    if not test:raise ValueError('inconsistent proof')
def rows(name):
    with (base/(name+'.csv')).open() as f:return list(csv.DictReader(f))
def pair(x,k):return [int(x[k+'_'+s+'_ns']) for s in ('lo','hi')]
def diff(a,b):return [a[0]-b[1],a[1]-b[0]]
def after_decision(x,k):
    d=pair(x,'decision')
    m=[a-b for a,b in zip(pair(x,k),d)]
    need(m[0]<=m[1])
    return m
def raw(path,tables):
    with path.open('rb') as f:need(hashlib.file_digest(f,'sha256').hexdigest()==pin)
    done=set()
    with path.open('rb') as stream:
        for ln in stream:
            a=json.loads(ln)
            if a['stage']!='main' or not a.get('policy'):continue
            s=a['policy']
            x=tables[a['trial']]
            f=s['chain']
            need(f['state']=='REVOKED' and f['action']=='quarantine' and f['collector_end_mono_ns']<=f['decision_mono_ns']<=f['label_mono_ns'][0])
            need(s['post_ok'] and a['trial'] not in done)
            done.add(a['trial'])
            t=s['decision_ns']
            need(diff([t,t],a['t0'])==pair(x,'decision'))
            def event(p,k):
                mark=p[k+'_utc_ns']
                u=p['utc_resolution_ns']
                return [mark-u,mark+u]
            candidates=sorted([p for p in a['probes'] if p['flow']=='target'
                and event(p,'start')[0]>s['creation_ns'][1] and event(p,'end')[1]<=a['t0'][0]+60*N],key=lambda p:p['seq'])
            success=[p for p in candidates if p['rc']==0]
            failed=[p for p in candidates if p['rc']!=0]
            need(success+failed==candidates and all(p['response_uid']==p['dest_uid']==a['identities']['target']['uid'] and p['http']==200 for p in success))
            need((len(success),len(candidates))==(x['success'],x['eligible']))
            need(diff(event(success[-1],'start'),s['creation_ns'])==pair(x,'last_start_from_api'))
            for mark,m in [('creation',s['creation_ns']),('last_ok',event(success[-1],'end')),
                           ('first_http_failure',event(failed[0],'end')),('fifth_http_failure',event(failed[4],'end'))]:
                need(after_decision(x,mark)==diff(m,[t,t]))
    need(done==set(tables))
def quant(v,p):
    x=sorted(v)
    return x[math.ceil(p*len(x))-1] if p!=.5 else statistics.median(x)
def main():
    for line in (base/'origins.sha256').read_text().splitlines():
        p,file=line.split('  ')
        need(hashlib.sha256((base/file).read_bytes()).hexdigest()==p)
    data={int(x['trial']):x for x in rows('chronology')}
    samples=rows('counterchecks')
    controls=rows('controls')
    need(len(data)==len(rows('chronology'))==len(samples)==30 and len(controls)==10)
    need(sorted(list(data)+[int(x['trial']) for x in controls])==list(range(1,41)))
    marks='published_commit revoked_read label creation last_ok first_timeout_start compatible_drop first_http_failure fifth_http_failure attributed_drop fifth_attributed_drop fifth_attributed_http series_inputs_end native_verdict_outer'.split()
    results=[]
    for row in samples:
        trial=int(row['trial'])
        v=data[trial]
        need('success' not in v and row['placement']==v['placement'] and row['block']==v['block'])
        v.update(success=int(row['ok_after_api']),eligible=int(row['all_after_api']))
        d=after_decision(v,'creation')
        first=pair(v,'last_start_from_api')
        start=[first[0]+d[1],first[1]+d[0]]
        need(start[0]<=start[1] and diff(after_decision(v,'last_ok'),d)==pair(v,'last_ok_from_api'))
        rec=dict(trial=trial,block=int(v['block']),placement=v['placement'],ok_after_api=v['success'],n_after_api=v['eligible'])
        for name in marks+['last_start','last_ok_from_api']:
            z=start if name=='last_start' else pair(v,name) if name=='last_ok_from_api' else after_decision(v,name)
            rec[name+'_lo_ns'],rec[name+'_hi_ns']=z
        results.append(rec)
    if len(sys.argv)>1:raw(Path(sys.argv[1]),data)
    need(len({x['block'] for x in results})==10)
    out=io.StringIO()
    w=csv.DictWriter(out,fieldnames=results[0],lineterminator='\n')
    w.writeheader()
    w.writerows(results)
    summary={}
    for placement in ('all','intra','inter'):
        group=[x for x in results if placement=='all' or x['placement']==placement]
        need(len(group)==(30 if placement=='all' else 15))
        info=summary[placement]=dict(n=len(group),last_start_5s_after_creation=sum(pair(data[x['trial']],'last_start_from_api')[0]>5*N for x in group),
            ok_after_api=sum(x['ok_after_api'] for x in group),n_after_api=sum(x['n_after_api'] for x in group))
        for name in marks+['last_start','last_ok_from_api']:
            vv=[pair(x,name) for x in group]
            stats=info[name]={str(p):[round(quant(v,p)/N,9) for v in zip(*vv)]for p in (.5,.95,.99,1)}
            if placement=='all':
                rng=random.Random(310129)
                blocks=[[z for x,z in zip(group,vv) if x['block']==b] for b in range(1,11)]
                need(all(len(b)==3 for b in blocks))
                boot=[tuple(map(statistics.median,zip(*(z for b in rng.choices(blocks,k=10) for z in b)))) for _ in range(5000)]
                stats['block_bootstrap_95_median_s']=[quant([v[i] for v in boot],q)/N for i,q in enumerate([.025,.975])]
    for k,outdata in [('relative_ns.csv',out.getvalue()),('delays_s.json',json.dumps(summary,indent=2)+'\n')]:
        path=base/k
        if '--init' in sys.argv and not path.exists():path.open('x').write(outdata)
        else:need(path.read_bytes()==outdata.encode())
    print('P2',len(results),'network trials, controls',len(controls), 'raw checked' if len(sys.argv)>1 else 'pinned tables')
if __name__=='__main__':main()
