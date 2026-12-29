"""Independent, offline review of P5 raw kind traces, separate from the published replay.

Read baseline only. Write the new p5-* tables under the sibling derived directory.
No signals are injected, no TRG code is imported, and no eligibility rule is waived.
"""
from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime
import base64, csv, gzip, hashlib, io, json, math, random, re, statistics
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'baseline'
OUT=ROOT/'derived'
NS=10**9
U,A='PeriodicUniform','Adaptive'
STRATS=(U,A)
CLASSES=('High','Medium','Low')
HORIZONS=(5,10,20,30)
def check(test,msg):
    if not test: raise ValueError(msg)
def read(path):
    check(SRC in path.parents and path==path.resolve(), 'unexpected source path')
    return path.read_bytes()
def lines(path):
    return [json.loads(x) for x in read(path).splitlines()]
def one(rows):
    [r]=rows
    return r
def table(name,rows):
    path=OUT/('p5-'+name+'.csv')
    check(path==path.resolve(), 'linked destination')
    with path.open('w',encoding='utf-8',newline='') as f:
        writer=csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator='\n')
        writer.writeheader()
        for row in rows:
            writer.writerow({k:json.dumps(v,ensure_ascii=False,separators=(',',':')) if isinstance(v,(dict,list)) else v
                             for k,v in row.items()})
def utc(s):
    t=datetime.fromisoformat(s)
    check(t.utcoffset() is not None, 'naive date')
    return int(t.timestamp())*NS + t.microsecond*1000
def section(row):
    return (row['start']['mono_ns'], row['end']['mono_ns'])
def intersect(x,y):
    return max(x[0],y[0])<=min(x[1],y[1])
def secs(x):
    return [k/NS for k in x]
def rel(u,a):
    return 2*abs(u-a)/(u+a) if u+a else None
def same(x,y):
    return math.isclose(x,y,abs_tol=1e-8,rel_tol=0.)
def count(scrape,strategy,skipped=False):
    key='trustgap_collector_calls'+('_skipped' if skipped else '')+'_total'
    entries=[]
    for line in scrape['result']['lines']:
        m=re.fullmatch(re.escape(key)+r'\{([^}]*)\}\s+(\S+)(?:\s+\d+)?',line)
        if not m: continue
        labels=dict(re.findall(r'(\w+)="([^"]*)"',m[1]))
        if labels=={'source_type':'ControlledEvidence','scheduling_strategy':strategy}:
            val=float(m[2])
            check(val.is_integer() and val>=0,'bad sample')
            entries.append(int(val))
    value=one(entries) if entries else None
    check((skipped or value is not None) and value==scrape['result']['skipped' if skipped else 'calls'],
          'counter mismatch')
    return value
def verified_sources(folder,access,refs,attempt):
    pub=read(folder/'source/public.raw')
    key=Ed25519PublicKey.from_public_bytes(pub)
    signed={}
    for rec in lines(folder/'source/evidence_log.jsonl'):
        payload=base64.b64decode(rec['payload_b64'],validate=True)
        key.verify(base64.b64decode(rec['signature_b64'],validate=True), payload)
        statement=json.loads(payload)
        check(statement==rec['statement'] and rec['payload_sha256']==hashlib.sha256(payload).hexdigest()
              and base64.b64decode(rec['signing_key_b64'])==pub,'wrong signed subject')
        subject=statement['subject']
        idx=(subject,statement['version'])
        check(subject in refs and idx not in signed and idx[1] in (1,2) and
              statement['status']==('trusted' if idx[1]==1 else 'revoked'),'version sequence')
        signed[idx]=rec
    check(len(signed)==24,'missing changes')
    for r in access:
        check(r['attempt']==attempt and r['subject'] in refs and r['status']=='OK' and
              r['http_code']==200 and r['returncode']==0 and
              (r['method'],r['route']) in [('GET','get'),('POST','revoke')],'unusable HTTP')
        obs=r['record']
        idx=(r['subject'],obs['statement']['version'])
        check(all(obs[k]==v for k,v in signed[idx].items()), 'read not in signed log')
        if r['method']=='POST': check(idx[1]==2, 'missing revocation')
def window_counts(a, rows, access, lifetime, refs, detail):
    strategy=a['strategy']
    begin,end=[r for r in rows if r['name']=='metrics']
    b0,b1=section(begin)
    e0,e1=section(end)
    stop=b1+72*NS
    check(b0<=b1<e0<=e1 and stop<=e0, 'non-monotone window')
    check([r['position'] for r in lifetime]==['start','end'] and
          lifetime[0]['mono_ns']<=b0<=e1<=lifetime[1]['mono_ns'] and
          len({r['identity'] for r in lifetime}|{r['result']['operator_identity'] for r in (begin,end)})==1,
          'process identity')
    before,after=[count(s,strategy) for s in (begin,end)]
    check(after>=before, 'counter reset')
    skipped=[count(s,strategy,True) for s in (begin,end)]
    skip_delta=skipped[1]-skipped[0] if None not in skipped else None
    check(skip_delta is None or skip_delta>=0, 'skipped counter reset')
    delta=after-before
    gets=[r for r in access if r['method']=='GET']
    windows={'nominal':stop,'between':e0}
    out=dict(**a, initial_start_ns=b0,initial_end_ns=b1,nominal_end_ns=stop,
             final_start_ns=e0,final_end_ns=e1,tail_ns=e0-stop,process_verified=True,
             counter_before=before,counter_after=after,increments=delta,skipped=skip_delta,
             get_errors=sum(r['http_code']!=200 for r in gets))
    for label,limit in windows.items():
        first=[r for r in gets if b1<=section(r)[0]<limit]
        last=[r for r in gets if b1<=section(r)[1]<limit]
        out[label+'_started']=len(first)
        out[label+'_ended']=len(last)
        out[label+'_counter_minus_get']=delta-len(first)
        out[label+'_get_per_minute']=len(first)*60*NS/(limit-b1)
        for c in CLASSES:
            out[label+'_'+c]=sum(refs[r['subject']].startswith(c.lower()+'-') for r in first)
    for k,t in [('initial_start',b0),('initial_end',b1),('nominal_end',stop),('final_start',e0),('final_end',e1)]:
        out[k+'_inflight']=[r['seq'] for r in gets if section(r)[0]<=t<section(r)[1]]
    out['edge_seq']=[r['seq'] for r in gets if stop<=section(r)[0]<e0]
    for r in gets:
        start,finish=section(r)
        if min(abs(start-b1),abs(start-stop),abs(start-e0))<=100_000_000 or (start<e1 and finish>=stop):
            detail.append(dict(**a,source_line=r['seq'],source_event_id=r['event_id'],slot=refs[r['subject']],
                get_start_ns=start-b1,get_end_ns=finish-b1,metric_start_ns=e0-b1,metric_end_ns=e1-b1,
                nominal=b1<=start<stop,between=b1<=start<e0))
    return out,begin,end
def primary(a,folder,access,rows,transport,refs,begin,plan):
    t=begin['end']['mono_ns']
    scans=[r for r in rows if r['name']=='assessments']
    pre=next(r for r in reversed(scans) if r['seq']<begin['seq'])
    scans=[r for r in scans if r['seq']>=pre['seq']]
    ids={o[0]:o[1] for o in pre['result']}
    check(len(ids)==12 and len(set(ids.values()))==12 and
          set(ids)==set(refs.values()) and all(o[5]=='TRUSTED' for o in pre['result']),'initial population')
    for r in scans:
        check(len(r['result'])==12 and all(o[1]==ids[o[0]] and o[3]==o[4]==1 and not o[9]
              for o in r['result']),'unstable population')
    events=[]
    for ref,slot in sorted(refs.items(), key=lambda e:e[1]):
        level=slot.split('-')[0].capitalize()
        post=one(r for r in access if r['method']=='POST' and r['subject']==ref)
        p0,p1=section(post)
        issued=utc(post['record']['statement']['issued_at'])
        commit=utc(post['record']['server_committed_at'])
        check(post['start']['utc_ns']-1000<=issued<=commit<=post['end']['utc_ns'], 'issuance timing')
        reads=sorted([r for r in access if r['method']=='GET' and r['subject']==ref],
                     key=lambda r:r['start']['mono_ns'])
        v2=next(r for r in reads if r['record']['statement']['version']==2)
        check(reads[0]['record']['statement']['version']==1 and p0<=section(v2)[1],
              'missing baseline or invalid signed chronology')
        states=[one(o for o in s['result'] if o[0]==slot) for s in scans]
        pos=next(i for i,val in enumerate(states) if val[5]=='REVOKED')
        check(pos>=1 and states[pos-1][5]=='TRUSTED' and all(v[5]=='REVOKED' for v in states[pos:]),
              'intermediate or transient state')
        prev,visible=scans[pos-1], scans[pos]
        left,right=prev['start'],visible['end']
        api=(max(0,left['mono_ns']-p1),right['mono_ns']-p0)
        check(api[1]>=api[0] and right['mono_ns']>=section(v2)[0], 'bad state bounds')
        path=f"/apis/trust.trustgap.io/v1alpha1/namespaces/{begin['namespace']}/artifacttrustassessments/p5-{slot}/status"
        candidates=[q for q in transport if q['method']=='PUT' and q['path']==path and q['code']==200
                    and not q['failed'] and max(issued,v2['start']['utc_ns'])<=q['start_ns']<=right['utc_ns']]
        put=one(candidates)
        absolute=(put['start_ns'],put['headers_ns'])
        wall=(absolute[0]-issued,absolute[1]-issued)
        off=lambda x:x['utc_ns']-x['mono_ns']
        # The Go epoch is process-local. Do not mix it with Python monotonic timestamps.
        local=[off(x) for x in (left,right,v2['start'],v2['end'],prev['end'],visible['start'])]
        projected=(absolute[0]-max(local)-p1,absolute[1]-min(local)-p0)
        direct=(left['utc_ns']-issued,right['utc_ns']-issued)
        matched=intersect(api,wall)
        # Exact identity for excess of PUT wall lower endpoint over API monotonic upper endpoint.
        step=off(right)-off(post['start'])
        slack=right['utc_ns']-absolute[0]
        origin=issued-post['start']['utc_ns']
        check(wall[0]-api[1]==step-slack-origin, 'offset identity')
        events.append(dict(**a, slot=slot,criticality=level,subject=ref,source_post_line=post['seq'],
          first_v2_line=v2['seq'],last_trusted_seq=prev['seq'],first_revoked_seq=visible['seq'],
          put_seq=put['sequence'],put_matches=len(candidates),post_start_mono_ns=p0,post_end_mono_ns=p1,
          issued_utc_ns=issued,commit_utc_ns=commit,put_start_utc_ns=absolute[0],put_headers_utc_ns=absolute[1],
          put_elapsed_mono_ns=put['elapsed_mono_ns'],put_wall_minus_elapsed_ns=absolute[1]-absolute[0]-put['elapsed_mono_ns'],
          api_last_start_mono_ns=left['mono_ns'],api_first_end_mono_ns=right['mono_ns'],
          post_utc_minus_mono_ns=off(post['start']),api_utc_minus_mono_ns=off(right),
          offset_change_ns=step,api_utc_slack_ns=slack,issued_after_post_start_ns=origin,
          put_minus_api_upper_ns=wall[0]-api[1],disjoint=not matched,
          disjoint_api_same_utc=not intersect(wall,direct),
          disjoint_local_projection=not intersect(api,projected),
          window_offset_ms=(p0-t)/10**6-plan[slot],
          api_s=secs(api),put_utc_s=secs(wall),api_utc_s=secs(direct),projected_s=secs(projected)))
    return events


def reconstruct():
    ledger=lines(SRC/'logs/attempts.jsonl')
    done=[r for r in ledger if r['tag']=='end' and r['stage']=='main' and r['plan']['exp']=='p5']
    check(len(done)==56 and all(r['status']=='ok' for r in done),'baseline changed')
    identities=lines(SRC/'logs/identities.jsonl')
    windows,events,edges,freshness=[],[],[],[]
    plan=json.loads(read(SRC/'protocol.yaml'))
    pairs=defaultdict(list)
    for r in done:
        trial=r['plan']
        check(trial in plan['main'], 'non-frozen trial')
        design=trial['pair']
        name=r['attempt']
        folder=SRC/'raw'/name
        payload=gzip.decompress(read(folder/'p5.jsonl.gz'))
        check(hashlib.sha256(payload).hexdigest()==read(folder/'p5.jsonl.sha256').decode().split()[0],
              'bad gzip checksum')
        rows=[json.loads(line) for line in payload.splitlines()]
        access=lines(folder/'source/access.jsonl')
        for stream in (rows,access):
            check(len({x['event_id'] for x in stream})==len(stream) and
                all(i==x['seq'] and section(x)[0]<=section(x)[1] and x['returncode']==0 and
                    x['host']==rows[0]['host'] for i,x in enumerate(stream,1)), 'sequence or clock')
        check(all(x['attempt_id']==name and x['pair_id']==design['pair_id'] and x['strategy']==trial['strategy']
                  for x in rows) and rows[-1]['name']=='finished','arm identity')
        rawplan=one(x['result'] for x in rows if x['name']=='plan')
        check(rawplan['events']==design['events'] and rawplan['duration_s']==72,'common trace')
        refs={v:k for k,v in rawplan['refs'].items()}
        check(len(refs)==12 and len({v.split('@')[-1] for v in refs})==12,'digest count')
        verified_sources(folder,access,refs,name)
        a=dict(pair_id=design['pair_id'],budget_cpm=design['budget_cpm'],strategy=trial['strategy'],attempt_id=name)
        pairs[a['pair_id']].append((a['strategy'],refs,design['order']))
        lifetime=[v for v in identities if v['attempt']==name]
        diag,begin,end=window_counts(a,rows,access,lifetime,refs,edges)
        windows.append(diag)
        freshness+=fresh(a,rows,access,begin,refs)
        transport=lines(SRC/'logs'/(name+'-transport.jsonl'))
        check(len({x['sequence'] for x in transport})==len(transport),'transport collision')
        events+=primary(a,folder,access,rows,transport,refs,begin,
                        {e['slot']:e['offset_ms'] for e in design['events']})
    check(all([e[0] for e in p]==p[0][2] and p[0][1]==p[1][1] for p in pairs.values()), 'pair order')
    return windows,events,edges,freshness

def compare(windows,events,edges):
    previous=[r for r in csv.DictReader(io.StringIO(read(SRC/'derived/p5-audit.csv').decode())) if r['stage']=='main']
    by_arm={r['attempt_id']:r for r in previous}
    published={(r['attempt_id'],e['slot']):e for r in previous for e in json.loads(r['events'])}
    check(len(by_arm)==len(windows)==56 and len(published)==len(events)==672, 'denominators')
    for r in windows:
        old=by_arm[r['attempt_id']]
        check(r['increments']==int(old['calls']) and r['nominal_started']==int(old['requests']), 'counter replication')
    for r in events:
        old=published[(r['attempt_id'],r['slot'])]
        check(all(same(l,h) for k,j in [('api_s','api_bounds_s'),('put_utc_s','put_wall_clock_s')]
                  for l,h in zip(r[k],old[j],strict=True)),'delay replication')
        check(r['disjoint']!=intersect(old['api_bounds_s'],old['put_wall_clock_s']),'classification replication')
    check(sum(r['disjoint'] for r in events)==7,'unexpected disjunctions')
    key='main-p5v3-120-24-periodicuniform-0fe79227aa25'
    special=one(r for r in windows if r['attempt_id']==key)
    record=one(e for e in edges if e['attempt_id']==key and e['source_line']==167)
    check([special[k] for k in ('increments','nominal_started','between_started')]==[143,142,143] and
        record['get_start_ns']==72001855524 and record['metric_start_ns']==72006177440
        and record['get_end_ns']<record['metric_start_ns'],'boundary event not confirmed')
    return record


def quantile(values,p):
    x=sorted(values)
    i=p*(len(x)-1)
    return x[int(i)]*(1-i%1)+x[math.ceil(i)]*(i%1)
def ci_bounds(blocks,seed):
    """Percentile envelope of lower and upper paired bounds, resampling whole traces."""
    if len(blocks)<10: return None
    r=random.Random(seed)
    n=len(blocks)
    lo,hi=[],[]
    for _ in range(5000):
        chosen=r.choices(blocks,k=n)
        lo.append(sum(v[0] for v in chosen)/n)
        hi.append(sum(v[1] for v in chosen)/n)
    return [sorted(lo)[125],sorted(hi)[4874]]
def average(data):
    return [statistics.mean(x[k] for x in data) for k in (0,1)]
def delta(AA,UU):
    return (AA[0]-UU[1],AA[1]-UU[0])
def rank(interval):
    return 'Adaptive' if interval[1]<0 else 'PeriodicUniform' if interval[0]>0 else 'indeterminate'
def rank_stats(intervals):
    c=Counter(rank(x) for x in intervals)
    return {k:c[k] for k in (*STRATS,'indeterminate')}
def contrasts(events):
    scenarios=[('api_s','all'),('put_utc_s','all'),('api_utc_s','all'),('projected_s','all'),
               ('api_s','matched_without_disjoint'),('put_utc_s','matched_without_disjoint')]
    rows=[]
    for b in (120,180):
        for level in CLASSES:
            cells=defaultdict(dict)
            for e in events:
                if e['budget_cpm']==b and e['criticality']==level:
                    cells[e['pair_id'],e['slot']][e['strategy']]=e
            check(all(set(v)==set(STRATS) for v in cells.values()),'paired subject missing')
            for method,group in scenarios:
                by_pair=defaultdict(list)
                by_arm=defaultdict(list)
                direct,reversals,changed=[],0,0
                for (pair_id,slot),v in cells.items():
                    if group!='all' and any(r['disjoint'] for r in v.values()): continue
                    d={s:[max(0.,v[s][method][0]),v[s][method][1]] for s in STRATS}
                    eff=delta(d[A],d[U])
                    original=delta(v[A]['api_s'],v[U]['api_s'])
                    changed+=rank(eff)!=rank(original)
                    reversals+={rank(eff),rank(original)}==set(STRATS)
                    by_pair[pair_id].append(eff)
                    direct.append(eff)
                    for strategy in STRATS:
                        by_arm[strategy].append(d[strategy])
                check(all(x[0]>=0 and x[1]<30 for data in by_arm.values() for x in data),
                      'latency cap or clock requires explicit handling')
                pair_means=[average(by_pair[k]) for k in by_pair]
                result=dict(budget_cpm=b,criticality=level,metric=method,scope=group,
                        pairs=len(pair_means),matched_slots=len(direct),excluded_matched_slots=len(cells)-len(direct),
                        paired_difference_s=average(pair_means),ci95_s=ci_bounds(pair_means,f'trg.p5.bootstrap.v1:20261227:{b}'),
                        faster=rank(average(pair_means)),pair_ranks=rank_stats(pair_means),slot_ranks=rank_stats(direct),
                        slots_changing_classification=changed,slots_reversed=reversals)
                for strategy,delays in by_arm.items():
                    result[strategy+'_median_s']=[statistics.median(v[k] for v in delays) for k in (0,1)]
                    for h in HORIZONS:
                        sure=sum(v[1]<=h for v in delays)
                        late=sum(v[0]>h for v in delays)
                        result[f'{strategy}_{h}s']=dict(n=len(delays),yes=sure,unknown=len(delays)-sure-late,no=late,
                                            rate_bounds=[sure/len(delays),1-late/len(delays)])
                rows.append(result)
    return rows

def fresh(a,rows,access,begin,refs):
    start=section(begin)[1]
    stop=start+72*NS
    scans=[r for r in rows if r['name']=='assessments']
    pre=max(r['seq'] for r in scans if r['seq']<begin['seq'])
    state=defaultdict(dict)
    for scan in scans:
        if scan['seq']<pre:continue
        for obs in scan['result']:
            if obs[7]:state[obs[0]][utc(obs[7])//NS]=obs[5]
    accepted=defaultdict(list)
    for r in access:
        if r['method']!='GET':continue
        slot=refs[r['subject']]
        z=r['record']['statement']['status'].upper()
        l=r['start']['utc_ns']//NS
        h=(r['end']['utc_ns']+200_000_000)//NS
        if any(state[slot].get(sec)==z for sec in range(l,h+1)):
            accepted[slot].append(section(r)[1])
    out=[]
    for slot in sorted(refs.values()):
        all_times=accepted[slot]
        check(all_times and min(all_times)<=start, 'no pre-check')
        before=max(t for t in all_times if t<=start)
        after=min((t for t in all_times if t>=stop),default=None)
        times=[before]+sorted(t for t in all_times if start<t<stop)+[after if after else stop]
        spans=[(y-x)/NS for x,y in zip(times,times[1:])]
        tau=(720 if a['strategy']==U else 1080)//a['budget_cpm']
        out.append(dict(**a,slot=slot,criticality=slot.split('-')[0].capitalize(),tau_s=tau,
                      gaps=len(spans),over_tau=sum(g>tau for g in spans),over_20=sum(g>20 for g in spans),
                      max_gap_s=max(spans),open_right=after is None,checks_inside=len(times)-2))
    return out

def wilson(k,n):
    z=1.959963984540054
    p=k/n
    r=z*math.sqrt(n*p*(1-p)+z*z/4)
    return [max(0,(k+z*z/2-r)/(n+z*z)),min(1,(k+z*z/2+r)/(n+z*z))]
def cost(windows,events,freshness):
    results={}
    for b in (120,180):
        x=[r for r in windows if r['budget_cpm']==b]
        pids=sorted(set(r['pair_id'] for r in x))
        panel=dict(planned_pairs=30,matched_pairs=len(pids),arms={},rate_comparisons={})
        for strategy in STRATS:
            y=[r for r in x if r['strategy']==strategy]
            count=len(y)
            check(count==len(pids),'arm count')
            total=sum(r['nominal_started'] for r in y)
            summ=dict(n=count,gets=total,increments=sum(r['increments'] for r in y),
                  hours=count*72/3600,source_cpm=60*total/(count*72),
                  get_errors=sum(r['get_errors'] for r in y),retries=None,caches=None,batches=0,
                  skipped_known_arms=sum(r['skipped'] is not None for r in y),by_class={})
            for level in CLASSES:
                g=[r for r in freshness if r['strategy']==strategy and r['criticality']==level and r['budget_cpm']==b]
                check(len(g)==count*4,'class population')
                sub=[e for e in events if e['strategy']==strategy and e['criticality']==level and e['budget_cpm']==b]
                req=sum(r['nominal_'+level] for r in y)
                impacted=len(set(r['pair_id'] for r in g if r['over_20']))
                check(not any(r['open_right'] for r in g),'starvation bound requires censoring')
                all_four={}
                for h in HORIZONS:
                    upper=[max(e['api_s'][1] for e in sub if e['pair_id']==pid) for pid in pids]
                    lower=[max(e['api_s'][0] for e in sub if e['pair_id']==pid) for pid in pids]
                    certain=sum(v<=h for v in upper)
                    possible=sum(v<=h for v in lower)
                    all_four[h]=dict(n=count,yes=certain,unknown=possible-certain,no=count-possible,
                        rate_bounds=[certain/count,possible/count],
                        wilson95=[wilson(certain,count)[0],wilson(possible,count)[1]])
                summ['by_class'][level]=dict(gets=req,share=req/total,tau_s=g[0]['tau_s'],
                    intervals=sum(r['gaps'] for r in g),over_tau=sum(r['over_tau'] for r in g),
                    over_20=sum(r['over_20'] for r in g),max_gap_s=max(r['max_gap_s'] for r in g),
                    any_over_20_traces=impacted,wilson95_any_over_20=wilson(impacted,count),
                    traces_all_four=all_four)
            panel['arms'][strategy]=summ
        for kind in ('nominal','between'):
            def cpm(group):
                n=sum(r[kind+'_started'] for r in group)
                dur=sum(r['final_start_ns']-r['initial_end_ns'] if kind=='between' else 72*NS for r in group)
                return n*60*NS/dur
            rates={s:cpm([r for r in x if r['strategy']==s]) for s in STRATS}
            paired={}
            for pid in pids:
                rows=[r for r in x if r['pair_id']==pid]
                paired[pid]=rel(*(cpm([r]) for r in rows))
            gap=rel(*rates.values())
            misses=sum(r[kind+'_counter_minus_get']!=0 for r in x)
            panel['rate_comparisons'][kind]=dict(source_cpm=rates,relative_gap=gap,within_2pct=gap<=.02,
               mismatched_arms=misses,pairs_above_2pct=sum(v>.02 for v in paired.values()),
               median_pair_gap=statistics.median(paired.values()),max_pair_gap=max(paired.values()),
               gaps=paired)
            if kind=='nominal':
                panel['comparable_rates']=len(pids)==30 and gap<=.02 and misses==0
        results[b]=panel
    return results

def main():
    global OUT
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,help="Nouveau dossier de contrôle au sein de la campagne")
    args=parser.parse_args()
    if args.out:
        OUT=args.out.resolve()
        check(OUT.is_relative_to(ROOT) and not OUT.is_relative_to(SRC) and not OUT.exists(),
              "output must be a new local review folder")
        OUT.mkdir(mode=0o700)
    else:
        OUT.mkdir(mode=0o700,exist_ok=True)
    w,e,d,f=reconstruct()
    line=compare(w,e,d)
    effects=contrasts(e)
    rates=cost(w,e,f)
    published=json.loads(read(SRC/'derived/p5-classes.json'))['budgets']
    for row in effects:
        if (row['metric'],row['scope'])!=('api_s','all'):continue
        prior=published[str(row['budget_cpm'])]
        cls=row['criticality']
        ref=prior['contrast_adaptive_minus_uniform_s'][cls]
        for j,k in enumerate(('lower','upper')):
            check(same(row['paired_difference_s'][j],ref[k]['mean']) and
                  same(row['ci95_s'][j],ref[k]['ci95'][j]),'paired effect replication')
        for s in STRATS:
            actual=rates[row['budget_cpm']]['arms'][s]['by_class'][cls]
            old=prior['classes'][cls][s]
            check(actual['intervals']==old['gaps'] and actual['over_tau']==old['over_tau'] and
                  same(actual['max_gap_s'],old['max_gap_s']) and same(actual['share'],old['share']),
                  'freshness replication')
            for h in HORIZONS:
                check(row[f'{s}_{h}s']['yes']==old['horizons'][str(h)]['yes'],'horizon replication')
    for name,rows in [('windows',w),('edges',d),('audit',e),('disjoint',[r for r in e if r['disjoint']]),
                      ('sensitivity',effects),('freshness',f)]:
        table(name,rows)
    summary=dict(scope='baseline/main',events=len(e),arms=len(w),primary_reproduced=True,source_line_167=line,
        disjoint=sum(r['disjoint'] for r in e),same_utc_disjoint=sum(r['disjoint_api_same_utc'] for r in e),
        projected_disjoint=sum(r['disjoint_local_projection'] for r in e),
        nominal_match=sum(not r['nominal_counter_minus_get'] for r in w),
        between_match=sum(not r['between_counter_minus_get'] for r in w),
        budgets=rates,sensitivity=effects)
    out=OUT/'p5-review.json'
    check(out.resolve()==out,'unsafe output')
    out.write_text(json.dumps(summary,ensure_ascii=False,allow_nan=False,indent=2)+'\n',encoding='utf-8')
    print({k:v for k,v in summary.items() if k not in ('budgets','sensitivity','source_line_167')})

if __name__=='__main__':main()

