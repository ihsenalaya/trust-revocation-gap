"""Audit indépendant P1/P4 depuis les journaux du lot de référence, sans import de la collecte."""
from pathlib import Path
from datetime import datetime
import argparse, base64, collections, csv, gzip, hashlib, json, math, random, statistics
from functools import lru_cache
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "derived"
SEC, GAP = 10**9, 750_000_000
SEED, DRAWS = 20261227, 10_000
SELECTED = (2,3,5,7,8,10,11,12,13,15)
MAIN = ('api_first','api_confirmed','cri_first','cri_confirmed')
VIEWS = MAIN + ('linux_initial','linux_global')
C = collections.Counter


def check(ok, err):
    if not ok:
        raise ValueError(err)


def lines(f):
    with f.open('rb') as src:
        return [json.loads(l) for l in src]


def raw(path):
    f = path/'raw.jsonl'
    if f.exists():
        return lines(f)
    data = gzip.decompress((path/'raw.jsonl.gz').read_bytes())
    check(hashlib.sha256(data).hexdigest()==(path/'raw.jsonl.sha256').read_text().split()[0],'raw checksum')
    return [json.loads(l) for l in data.splitlines()]


def iso(ts):
    dt = datetime.fromisoformat(ts)
    return int(dt.timestamp())*SEC+dt.microsecond*1000


def diff(a,b):
    return [a[0]-b[1],a[1]-b[0]] if a and b else None


def latest(bounds):
    return [max(x) for x in zip(*bounds)] if bounds and all(bounds) else None


def sign(v):
    return 'missing' if not v else 'negative' if v[1]<0 else 'positive' if v[0]>0 else 'uncertain'


def order(a,b):
    return {'negative':'before','positive':'after','uncertain':'uncertain','missing':'missing'}[sign(diff(a,b))]


def seconds(v):
    return [x/SEC for x in v] if v else None


def median(intervals):
    xs = [x for x in intervals if x]
    return [statistics.median(c)/SEC for c in zip(*xs)] if xs else None


def timing(root, event, rec):
    path = root/'raw'/event['attempt']/'source'
    pk = (path/'public.raw').read_bytes()
    key = Ed25519PublicKey.from_public_bytes(pk)
    history = lines(path/'evidence_log.jsonl')
    access = lines(path/'access.jsonl')
    check([r['statement']['version'] for r in history]==[1,2], 'signed versions')
    for r in history:
        b = base64.b64decode(r['payload_b64'],validate=True)
        key.verify(base64.b64decode(r['signature_b64'],validate=True),b)
        check(json.loads(b)==r['statement'] and hashlib.sha256(b).hexdigest()==r['payload_sha256']
              and base64.b64decode(r['signing_key_b64'])==pk, 'signed body')
    for r in history:
        r["server_committed_at"]=next(v["record"]["server_committed_at"] for v in access if v["record"]["payload_sha256"]==r["payload_sha256"])
    for r in access:
        check(r['attempt']==event['attempt'] and r['status']=='OK' and r['returncode']==0
              and r['http_code']==200 and r['record'] in history, 'source access')
    v2 = history[1]
    rv = rec['revoke'][0]['result']
    check(v2['statement']['status']=='revoked' and rv['payload_sha256']==v2['payload_sha256']
          and rv['committed']==v2['server_committed_at'] and rv['issued_at']==v2['statement']['issued_at']
          and rec['availability'][0]['result']==rv, 'publication')
    reads = [r for r in access if r['route']=='get' and not r['observer_probe']]
    check(reads[0]['record']==history[0], 'no initial trust')
    first = next(r for r in reads if r['record']==v2)
    controller = [first['start']['utc_ns'],first['end']['utc_ns']]
    t0 = [iso(rv['issued_at']),iso(rv['committed'])+999]
    check(t0[0]<=t0[1] and rec['control_ok'][0]['duration_s']>=5,'time anchor')
    statuses = rec['ata']
    j = next(i for i,s in enumerate(statuses) if s['result']['trust']=='REVOKED')
    check(j>0 and statuses[j]['result']['action']=='evict' and statuses[j-1]['result']['trust']=='TRUSTED',
          'state transition')
    outer = [max(statuses[j-1]['start_utc_ns'],controller[0],t0[0]),statuses[j]['end_utc_ns']]
    transport = lines(root/'logs'/(event['attempt']+'-transport.jsonl'))
    scope = '/namespaces/'+event['namespace']+'/'
    calls = [r for r in transport if controller[0]<=r['start_ns']<=outer[1] and scope in r['path']]
    def bounds(r):
        check(r['start_ns']<=r['headers_ns'],'transport UTC')
        return [r['start_ns'],r['headers_ns']]
    patch = [bounds(r) for r in calls if r['method']=='PATCH' and r['path'].endswith('/deployments/p14-work')]
    evict = [bounds(r) for r in calls if r['method']=='POST' and r['path'].endswith('/eviction')]
    put = [bounds(r) for r in calls if r['method']=='PUT' and not r['failed'] and r['code']==200
           and r['path'].endswith('artifacttrustassessments/p14-work/status')]
    state = [max(outer[0],put[0][0]),min(outer[1],put[0][1])] if len(put)==1 else outer
    check(state[0]<=state[1], 'status intersection')
    return dict(t0=t0, state=state, outer_state=outer, put_candidates=put, patch=patch, evict=evict,
                patch_then_evictions=bool(patch and evict and patch[0][1]<=min(e[0] for e in evict)),
                controller=controller, available=[rec['availability'][0][k+'_utc_ns'] for k in ('start','end')],
                decision=[controller[0],patch[0][0]] if patch else None,
                commit=[t0[1]-999,t0[1]], subject=rv['subject'])


def offsets(group,arm):
    clocks = {(arm['host'],arm['boot']):[-1_000,1_000]}
    check(len(group['sync_bounds'])==2, 'missing clock pair')
    for sync in group['sync_bounds']:
        by = collections.defaultdict(list)
        for r in sync['records']:
            by[r['host'],r['boot']].append(r)
        check(len(by)==2,'nodes')
        for k,r in by.items():
            check(len(r)==3,'clock calibration')
            a,b = min(r,key=lambda x:x['roundtrip_ns'])['offset_bounds_ns']
            check(0<=b-a<SEC/2,'unbounded offset')
            c,d = clocks.get(k,(a,b))
            clocks[k] = [min(a,c),max(b,d)]
    return clocks


def valid(r):
    return (r['state'] in ('ABSENT','PRESENT') and r['error'] is None and r['rc']==0
            and 0<=r['end_ns']-r['start_ns']<=GAP)


def sequences(samples, bound, cid=None, strict=False):
    """Première absence de chaque séquence, confirmation éventuelle et dernier état."""
    runs, previous, first, last, last_absence = [], None, None, None, None
    returns, invalid, gaps, times = [], [], [], []
    for r in samples:
        if previous:
            gap = r['end_ns']-previous['end_ns']
            check(r['start_ns']>=previous['end_ns'],'overlapping monotonic samples')
            times.append(gap)
            if gap>GAP or (strict and r['start_ns']-previous['start_ns']>GAP):
                gaps.append(r['event'])
                first=None
        previous = r
        if not valid(r) or (strict and r['start_utc_ns']>r['end_utc_ns']):
            invalid.append(r['event'])
            first=None
            continue
        if any(c['running'] and (cid is None or cid==c.get('cid')) for c in r['items']):
            if last_absence:
                returns.append(r['event'])
            last_absence=first=None
            last=r
        else:
            last_absence=r
            if not first:
                first=r
                runs.append(dict(prior=last,first=r,confirmed=None))
            if not runs[-1]['confirmed'] and r['start_ns']-first['end_ns']>=SEC:
                runs[-1]['confirmed']=r
    stable = next((r for r in runs if r['confirmed']),None)
    def project(s):
        return dict(first=bound(s['first']),confirmed=bound(s['confirmed']),
                    stop=[bound(s['prior'])[0],bound(s['first'])[1]] if s['prior'] else None,
                    events=[r['event'] if r else None for r in s.values()]) if s else None
    return dict(stable=project(stable), last_run=project(runs[-1]) if first else None,
                sequences=len(runs), returns=returns, unknown=invalid, gaps=gaps,
                median_period_ns=statistics.median(times) if times else None,max_gap_ns=max(times,default=0),
                valid_last=bound(samples[-1]) if valid(samples[-1]) else None, last_state=samples[-1]['state'])


def extract(root,event):
    samples = raw(root/'raw'/event['attempt'])
    check([r['seq'] for r in samples]==list(range(1,len(samples)+1)) and
          len({r['event'] for r in samples})==len(samples) and
          all(r['attempt']==event['attempt'] and r['namespace']==event['namespace'] for r in samples),
          'event identity')
    meta=dict(attempt=event['attempt'],block=event['plan']['block'],profile=event['plan']['profile'],
              long=event['plan']['exp']=='p1',retry_of=event.get('retry_of'),events=len(samples))
    if samples[-1]['probe']!='finished':
        return dict(meta,valid=False,errors=[(r['probe'],r.get('error')) for r in samples if r.get('error')])
    rec=collections.defaultdict(list)
    for s in samples:
        rec[s['probe']].append(s)
    arm=rec['armed'][0]
    initial={c['cid']:c for c in arm['baseline']}
    initial_uids={c['uid'] for c in initial.values()}
    hosts={c['node'] for c in initial.values()}
    dates=timing(root,event,rec)
    digests=set(rec['plan'][0]['digests'])
    check(len(initial)==len(initial_uids)==2 and len(hosts)==(2 if meta['long'] else 1)
          and all(c['ready'] and c['running'] and not c['deleting'] and c['restarts']==0
                  and c['image']==dates['subject'] and c['image_id'].split('@')[-1] in digests
                  and meta['profile'] in c['command_ok'] for c in initial.values()),'armed baseline')
    clocks=offsets(rec,arm)
    def bound(r):
        if not r:
            return None
        a,b=clocks[r['host'],r['boot']]
        if r['start_utc_ns']>r['end_utc_ns']:
            return None
        return [r['start_utc_ns']+a,r['end_utc_ns']+b]
    streams={}
    for key,token in arm['arm_events'].items():
        probe,host=key.split('/')
        start=next(r['seq'] for r in rec[probe] if r['event']==token)
        data=[r for r in rec[probe] if r['host']==host and r['seq']>=start]
        check(all((r['state']=='PRESENT')==any(item['running'] for item in r['items'])
                  for r in data if valid(r)), 'inconsistent state')
        expected={cid for cid,c in initial.items() if probe=='api' or c['node']==host}
        check({i['cid'] for i in data[0]['items'] if i['running']}==expected, 'wrong arm scope')
        streams[key]=data
    check(len(streams)==5,'five channels')
    reports={k:sequences(s,bound) for k,s in streams.items()}
    for key,v in reports.items():
        check(v['stable'] is not None, 'first window missing')
    origin={k:latest([v['stable'][endpoint] for key,v in reports.items() if key.startswith(view+'/')
            and (view=='api' or key.split('/')[1] in hosts)])
            for k in MAIN for view,endpoint in [k.split('_')]}
    bycid={}
    proof=[]
    episodes=[]
    live_pids=set()
    for r in rec['bind']:
        check(valid(r) and len(r['items'])==1,'failed bind')
        c=r['items'][0]
        uid,cid=c['uid'],c['cid']
        check(cid not in bycid and (c['image_ref'] or c['image_id']).split('@')[-1] in digests and
              'pod'+uid in c['cgroup'].replace('_','-') and cid in c['cgroup'] and c['name']=='app'
              and any(v['role']=='pid1' for v in c['processes']), 'binding')
        check(any(any(i['cid']==cid and i['uid']==uid and i['pod']==c['pod'] for i in q.get('items',[]))
                  for q in streams['cri/'+r['host']]),'CRI identity')
        data=streams['linux/'+r['host']]
        if cid not in initial:
            data=[r]+[x for x in data if x['start_ns']>r['end_ns']]
        flags=[]
        for x in data:
            if not valid(x):
                continue
            z=next((it for it in x['items'] if it['cid']==cid),None)
            check(z and z['uid']==uid and z['inode']==c['inode'] and z['cgroup']==c['cgroup']
                  and z['init_ticks']==c['init_ticks'] and z['init_pid']==c['init_pid']
                  and z['running']==bool(z['processes']), 'cgroup population')
            if not z['processes']:
                flags.append((x,False))
                continue
            flags.append((x,True))
            for v in z['processes']:
                check(v['state'] not in ('X','Z') and v['nspid'][0]==v['pid'] and len(v['nspid'])>=2
                      and (v['nspid'][-1]==1)==(v['role']=='pid1')==
                          (v['pid']==c['init_pid'] and v['start_ticks']==c['init_ticks'])
                      and v['cgroup'].startswith(c['cgroup']), 'PID provenance')
                live_pids.add((r['host'],cid,v['pid'],v['start_ticks']))
                proof.append(dict(event=x['event'],uid=uid,cid=cid,initial=cid in initial,
                    pid=v['pid'],ticks=v['start_ticks'],role=v['role'],host=r['host'],bounds=bound(x)))
        local=sequences(data,bound,cid)
        runs=[]
        previous=None
        for obs,positive in flags:
            if positive:
                if not runs or runs[-1].get('absence'):
                    runs.append(dict(prior=previous,first=obs))
                runs[-1]['last']=obs
            else:
                if runs and not runs[-1].get('absence'):
                    runs[-1]['absence']=obs
                previous=obs
        stop=None
        for i,run in enumerate(runs,1):
            last=run['last']
            after=run.get('absence')
            lo,hi=bound(run['first']),bound(last)
            start=[bound(run['prior'])[0],lo[1]] if run['prior'] else None
            end=[hi[0],bound(after)[1]] if after else None
            next_run=runs[i]['first']['start_ns'] if i<len(runs) else math.inf
            subset=[s for s in data if last['start_ns']<=s['start_ns']<next_run]
            confirmed=sequences(subset,bound,cid)['stable'] if after else None
            stop=end if confirmed else None
            after_view={}
            for view in ('api','cri'):
                ref=origin[view+'_confirmed']
                after_view[view]=[max(0,hi[0]-max(lo[1],ref[1])),
                    max(0,end[1]-max(start[0] if start else ref[0],ref[0])) if end else None]
            episodes.append(dict(attempt=meta['attempt'],uid=uid,cid=cid,host=r['host'],initial=cid in initial,
                number=i,first_event=run['first']['event'],last_event=last['event'],first_presence_ns=lo,
                last_presence_ns=hi,start_ns=start,end_ns=end,first_absence=after['event'] if after else None,
                confirmed=confirmed['events'][2] if confirmed else None,
                duration_ns=diff(end,start),span_min_ns=max(0,hi[0]-lo[1]),after_view_ns=after_view))
        bycid[cid]=dict(uid=uid,host=r['host'],initial=cid in initial,bind=r['event'],init_pid=c['init_pid'],
                        init_ticks=c['init_ticks'],inode=c['inode'],image=c['image_ref'],cgroup=c['cgroup'],
                        first_stop=local['stable']['stop'] if local['stable'] else None,
                        stop=stop,final_state='confirmed' if stop else 'unconfirmed' if after else 'active')
    reported={c['cid'] for rows in streams.values() for row in rows if valid(row)
              for c in row['items'] if c['running'] and c.get('cid')}
    check(reported==set(bycid) and all(bycid[k]['uid']==v['uid'] for k,v in initial.items()),'unlinked identity')
    origin.update(linux_initial=latest([bycid[k]['first_stop'] for k in initial]),
                  linux_global=latest([v['stop'] for v in bycid.values()]))
    categories={}
    for view in ('api','cri'):
        ref=origin[view+'_confirmed']
        case={}
        for init,name in ((True,'initial'),(False,'replacement')):
            witness=max((r for r in proof if r['initial']==init),key=lambda r:r['bounds'][0],default=None)
            case[name]=witness
            case[name+'_later']=bool(witness and witness['bounds'][0]>ref[1])
        case['group']='both' if case['initial_later'] and case['replacement_later'] else (
            'initial' if case['initial_later'] else 'replacement' if case['replacement_later'] else 'no_proof')
        case['vs_initial']=order(ref,origin['linux_initial'])
        case['vs_global']=order(ref,origin['linux_global'])
        categories[view]=case
    common=latest([v['stable']['confirmed'] for v in reports.values()])
    until=[[v['valid_last'][i] for v in reports.values()] for i in (0,1)]
    span=diff([min(v) for v in until],common)
    reversed_events=[r['event'] for r in samples if 'end_utc_ns' in r and r['start_utc_ns']>r['end_utc_ns']]
    strict={k:sequences(rows,bound,strict=True) for k,rows in streams.items()}
    horizon=60 if meta['long'] else 1
    coverage=all(any(valid(row) and bound(row) and bound(row)[0]>=common[1]+horizon*SEC for row in data)
                 for data in streams.values())
    before_marker=rec['confirmed'][0]['seq']
    current=[sequences([r for r in data if r['seq']<before_marker],bound,strict=True)['last_run']
             for data in streams.values()]
    anchor=latest([v['confirmed'] if v else None for v in current])
    simultaneous_span=diff([min(v) for v in until],anchor)
    owner=[v for r in rec['owners'] if valid(r) for v in r['items']]
    return dict(meta,valid=True,channels=reports,identities=bycid,points_ns=origin,timing_ns=dates,
                episodes=episodes,pids=len(live_pids),categories=categories,
                scale_zero=all(any(v['desired']==0 and v['kind']==k for v in owner)
                               for k in ('deployments','replicasets')),
                reversed_utc=reversed_events,strict_first_unchanged=all(
                    v['stable']==strict[k]['stable'] for k,v in reports.items()),
                manager_s=rec['observation_end'][0]['observed_mono_s']-rec['confirmed'][0]['observed_mono_s'],
                span_ns=span,horizon_s=horizon,covered=coverage,
                simultaneous_reference_ns=anchor,simultaneous_span_ns=simultaneous_span,
                simultaneous_covered=bool(simultaneous_span and simultaneous_span[0]>=horizon*SEC),
                no_gap_or_unknown=all(not v['gaps'] and not v['unknown'] for v in strict.values()),
                reappearance=any(v['returns'] for v in reports.values()),
                after_order=order(origin['api_confirmed'],origin['cri_first']))


def metrics(row):
    pts,t = row['points_ns'],row['timing_ns']
    out={k+'_minus_'+o:diff(pts[k],t[o]) for k in VIEWS for o in ('t0','state')}
    for a,b in (('api_first','cri_first'),('api_confirmed','cri_confirmed'),('api_confirmed','cri_first'),
                ('api_confirmed','linux_initial'),('api_confirmed','linux_global'),
                ('cri_confirmed','linux_initial'),('cri_confirmed','linux_global')):
        out[a+'_minus_'+b]=diff(pts[a],pts[b])
    return out


def decomposition(row):
    pts,t=row['points_ns'],row['timing_ns']
    # Un intervalle désigne un événement, et non le point milieu d'une requête.
    points={k:t[k] for k in ('t0','commit','available','controller','decision','state')}
    points.update(pts)
    points['patch']=t['patch'][0] if t['patch'] else None
    points['first_evict']=t['evict'][0] if t['evict'] else None
    points['last_evict']=t['evict'][-1] if t['evict'] else None
    out={k+'_minus_t0':diff(v,t['t0']) for k,v in points.items() if k not in ('t0','commit')}
    out['publication_width']=[t['t0'][1]-t['t0'][0]]*2
    for a,b in [('available','commit'),('controller','commit'),('decision','controller'),('patch','controller'),
                ('first_evict','patch'),('last_evict','first_evict'),('state','controller'),('state','last_evict'),
                ('api_first','state'),('cri_first','state'),('api_first','patch'),('cri_first','patch'),
                ('api_confirmed','api_first'),('cri_confirmed','cri_first'),
                ('linux_initial','state'),('linux_global','state'),('linux_global','linux_initial'),
                ('api_confirmed','cri_first')]:
        out[a+'_minus_'+b]=diff(points[a],points[b])
    return out


@lru_cache(maxsize=24)
def draws(n):
    rng=random.Random(SEED)
    return [rng.choices(range(n),k=n) for _ in range(DRAWS)]


def percentile(x,q):
    p=q*(len(x)-1)
    i=int(p)
    return x[i]+(x[min(i+1,len(x)-1)]-x[i])*(p-i)


def confidence(vals):
    if len(vals)<2:
        return None
    boot=[sorted(statistics.median(col[i] for i in idx) for idx in draws(len(vals)))
          for col in zip(*vals)]
    return [percentile(boot[0],.025)/SEC,percentile(boot[1],.975)/SEC]


def test(vals):
    n=len(vals)
    count=C(map(sign,vals))
    largest=max(count['positive'],count['negative'])
    k=min(n//2,n-largest)
    prob=min(1.,2*sum(math.comb(n,i) for i in range(k+1))/2**n) if n else None
    return dict(n=n,median_s=median(vals),ci95_s=confidence(vals),negative=count['negative'],
                positive=count['positive'],uncertain=count['uncertain'],conservative_p=prob)


def holm(table,field):
    p=0
    for rank,row in enumerate(sorted(table,key=lambda r:r['conservative_p'] if r['n'] else 1)):
        p=max(p,min(1,(len(table)-rank)*(row['conservative_p'] if row['n'] else 1)))
        row[field]=p if row['n'] else None


def pairs(rows,cohort):
    groups=collections.defaultdict(dict)
    for row in rows:
        prof=row['profile']
        check(prof not in groups[row['block']], 'duplicate paired arm')
        groups[row['block']][prof]=row
    details=[]
    for block,group in sorted(groups.items()):
        g,s=group.get('grace0'),group.get('sigterm')
        order=[x['profile'] for x in group.values()]
        a,b=[metrics(v) if v else {} for v in (g,s)]
        for k in metrics(next(iter(group.values()))):
            effect=diff(a.get(k),b.get(k))
            details.append(dict(cohort=cohort,block=block,order=order,metric=k,
                                grace0_s=seconds(a.get(k)),sigterm_s=seconds(b.get(k)),
                                grace0_minus_sigterm_ns=effect,sign=sign(effect),
                                recovered=any(v['retry_of'] for v in group.values())))
    estimates=[]
    for k in metrics(rows[0]) if rows else []:
        target=[s for s in details if s['metric']==k]
        values=[x['grace0_minus_sigterm_ns'] for x in target if x['sign']!='missing']
        estimates.append(dict(cohort=cohort,metric=k,total=len(target),missing=len(target)-len(values),**test(values)))
    family=[v for v in estimates if v['metric'] in [k+'_minus_'+o for k in MAIN for o in ('t0','state')]]
    holm(family,'holm_eight')
    holm(estimates,'holm_all')
    return details,estimates


def summary(rows):
    by=collections.defaultdict(list)
    for row in rows:
        by[row['block']].append(row)
    result=dict(n=len(rows),blocks=len(by),recovered=sum(bool(r['retry_of']) for r in rows),
                strict_horizon=sum(r['covered'] for r in rows),
                simultaneous_horizon=sum(r['simultaneous_covered'] for r in rows),strict_and_clean=sum(
                    r['covered'] and r['no_gap_or_unknown'] for r in rows),
                replacements=sum(len(r['identities'])>2 for r in rows),
                negative_then_positive=sum(r['reappearance'] for r in rows),
                global_confirmed=sum(bool(r['points_ns']['linux_global']) for r in rows),
                final_state_missing=C(v['final_state'] for r in rows for v in r['identities'].values()
                                      if v['final_state']!='confirmed'))
    for view in ('api','cri'):
        known=[r['categories'][view] for r in rows]
        later=[sum(r['categories'][view]['group']!='no_proof' for r in part) for part in by.values()]
        nums=[len(part) for part in by.values()]
        scores=sorted(sum(later[i] for i in idx)/sum(nums[i] for i in idx) for idx in draws(len(by))) if len(by)>1 else []
        result[view]=dict(group=C(x['group'] for x in known),proved=sum(later),
                    ci95=[scores[249],scores[9749]] if scores else None,
                    vs_initial=C(x['vs_initial'] for x in known),vs_global=C(x['vs_global'] for x in known))
    return result


def breakdown(rows,label):
    result=[]
    for profile in ('default','grace0','sigterm'):
        data=[r for r in rows if r['profile']==profile]
        times=[decomposition(r) for r in data]
        for k in times[0] if times else []:
            vals=[x[k] for x in times if x[k]]
            result.append(dict(cohort=label,profile=profile,stage=k,n=len(vals),total=len(times),
                          median_s=median(vals),signs=C(sign(x[k]) for x in times)))
    return result


def table(name,rows):
    path=OUT/('p14-'+name+'.csv')
    with path.open('w',encoding='utf-8',newline='') as f:
        writer=csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for r in rows for k in r)))
        writer.writeheader()
        for row in rows:
            writer.writerow({k:json.dumps(v,ensure_ascii=False,separators=(',',':')) if isinstance(v,(list,dict))
                             else v for k,v in row.items()})


def save(name,obj):
    (OUT/('p14-'+name+'.json')).write_text(json.dumps(obj,ensure_ascii=False,
                                                  allow_nan=False,indent=2)+'\n',encoding='utf-8')


def sensitivity(rows):
    output=[]
    for origin in ('t0','state'):
        for endpoint in MAIN+('linux_initial','linux_global'):
            key=endpoint+'_minus_'+origin
            for omit in [None]+sorted({r['block'] for r in rows}):
                grouped=collections.defaultdict(dict)
                for r in rows:
                    if r['block']==omit:
                        continue
                    grouped[r['block']][r['profile']]=metrics(r)[key]
                diffs=[diff(g['grace0'],g['sigterm']) for g in grouped.values()]
                output.append(dict(metric=key,omitted=omit,n=sum(bool(x) for x in diffs),
                                   median_s=median(diffs),counts=C(map(sign,diffs))))
    return output


def main():
    global OUT
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,help="Nouveau dossier de contrôle au sein de la campagne")
    args=parser.parse_args()
    if args.out:
        OUT=args.out.resolve()
        check(OUT.is_relative_to(ROOT) and not OUT.is_relative_to(ROOT/"baseline") and not OUT.exists(),
              "output must be a new local review folder")
        OUT.mkdir(mode=0o700)
    else:
        OUT.mkdir(mode=0o700,exist_ok=True)
    root=ROOT/'baseline' 
    registry=lines(root/'logs/attempts.jsonl')
    attempts=[r for r in registry if r['tag']=='start' and r['stage']=='main' and r['plan']['exp'] in ('p1','p4')]
    extracted=[extract(root,e) for e in attempts]
    valid=[r for r in extracted if r['valid']]
    invalid=[r for r in extracted if not r['valid']]
    short=[r for r in valid if not r['long']]
    long=[r for r in valid if r['long']]
    trials=[]
    for row in valid:
        unconfirmed=[v['final_state'] for v in row['identities'].values() if v['final_state']!='confirmed']
        compact={k:row[k] for k in ('attempt','block','profile','long','retry_of','events','scale_zero',
                  'pids','manager_s','horizon_s','covered','no_gap_or_unknown','reappearance')}
        compact.update(span_s=seconds(row['span_ns']),simultaneous_span_s=seconds(row['simultaneous_span_ns']),
                       simultaneous_covered=row['simultaneous_covered'],new_cids=len(row['identities'])-2,unconfirmed=unconfirmed,
                       patch_first=row['timing_ns']['patch_then_evictions'],
                       status_candidates=len(row['timing_ns']['put_candidates']),
                       api_presence=row['categories']['api']['group'],cri_presence=row['categories']['cri']['group'])
        compact.update({k:seconds(v) for k,v in metrics(row).items()})
        trials.append(compact)
    groups=dict(original_first=[r for r in short if not r['retry_of']],original_recovered=short,
                retry_only=[r for r in short if r['retry_of']],
                selected_baseline=[r for r in short if r['block'] in SELECTED],
                long_baseline=long,long04_baseline=[r for r in long if r['block']==4])
    all_pairs=[]; tests=[]; decomposition_rows=[]
    for name,group in groups.items():
        decomposition_rows.extend(breakdown(group,name))
        if name in ('original_first','original_recovered','selected_baseline'):
            detail,estimate=pairs(group,name)
            all_pairs.extend(detail)
            tests.extend(estimate)
    stat=dict(analysis='baseline',seed=SEED,draws=DRAWS,selected_baseline_blocks=SELECTED,
        attempts=len(extracted),invalid=invalid,finished=len(valid),events=sum(r['events'] for r in valid),
        bound_initial_uids=len({i['uid'] for r in valid for i in r['identities'].values() if i['initial']}),
        proved_cids=sum(len(r['identities']) for r in valid),first_sequences=sum(
            bool(ch['stable']) for r in valid for ch in r['channels'].values()),
        signed_pairs=len(valid),unique_put=sum(len(r['timing_ns']['put_candidates'])==1 for r in valid),
        scale_zero=sum(r['scale_zero'] for r in valid),patch_then_evictions=sum(
            r['timing_ns']['patch_then_evictions'] for r in valid),
        channels_with_gap_or_unknown=sum(bool(v['unknown'] or v['gaps']) for r in valid for v in r['channels'].values()),
        utc_reversed=[r['attempt'] for r in valid if r['reversed_utc']],
        strict_first_unchanged=sum(r['strict_first_unchanged'] for r in valid),
        groups={k:summary(g) for k,g in groups.items()},
        permutations=C(' '.join(r['profile'] for r in short if r['block']==i) for i in sorted({r['block'] for r in short})),
        profile={p:summary([r for r in short if r['profile']==p]) for p in ('default','grace0','sigterm')})
    save('review',stat)
    save('evidence',extracted)
    table('trials',trials)
    table('blocks',all_pairs)
    table('sign',tests)
    table('decomposition',decomposition_rows)
    table('sensitivity',sensitivity(short))
    table('episodes',[e for r in valid for e in r['episodes']])
    table('streams',[dict(attempt=r['attempt'],channel=key,**v) for r in valid for key,v in r['channels'].items()])
    print(json.dumps({k:stat[k] for k in ('events','finished','bound_initial_uids','first_sequences','unique_put',
                                        'channels_with_gap_or_unknown','strict_first_unchanged')}))


if __name__=='__main__':
    main()
