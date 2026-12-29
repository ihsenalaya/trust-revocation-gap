"""Vérification indépendante après clôture. Les vues en clair restent dans le lot privé."""
from collections import defaultdict, Counter
import json
from pathlib import Path
from statistics import median

def must(value,reason):
    if not value:raise ValueError(reason)
def one(seq,label):
    seq=list(seq)
    must(len(seq)==1,label)
    return seq[0]
def read(path):
    must(path.resolve(strict=True)==path,'linked trace')
    with path.open() as stream:
        for line in stream:
            must(line.endswith('\n'),'partial log')
            yield json.loads(line)
def split(a,b):
    if not a or not b:return None
    return [a[0]-b[1],a[1]-b[0]]
def joint(*intervals):
    low=max(a for a,b in intervals)
    high=min(b for a,b in intervals)
    must(low<=high,'incompatible bounds')
    return [low,high]
def watch_target(parts,anchor,uid):
    if not parts:return None,'absent'
    must(anchor['result']['trust']=='TRUSTED' and anchor['result']['uid']==uid,'watch anchor')
    rv=anchor['result']['rv']
    seen={rv}
    for i,part in enumerate(parts):
        if not part['complete'] or part['error'] or part['code']!=200:return None,'broken'
        must(part['part']==i and part['rv']==rv and part['anchor']==anchor['event'],'watch continuity')
        for event in part['seen']:
            must(event['uid']==uid and event['rv'] and event['rv'] not in seen,'watch identity')
            must(part['start_ns']<=event['start_ns']<=part['end_ns'],'watch timing')
            seen.add(event['rv']);rv=event['rv']
            if event['trust']=='REVOKED':
                must(event['action']=='evict','watch action')
                return event,'rv_observed'
    return None,'no_transition'

def transport_status(links,uid,target,ns,outer,observations):
    """Le dernier RV vu par GET peut être plus récent que le premier RV révoqué."""
    if not target:return None
    candidates=[]
    for z in links:
        if z['evidence']!='attributed':continue
        d,q,r,t=(z.get(k) for k in ('decision','request','response','transport'))
        if not all((d,q,r,t)) or r['resource_version']!=target['rv']:continue
        rid=z['reconcile_id']
        if not (all(x['uid']==uid and x['name']=='p14-work' and x['state']=='REVOKED' and
                    x['action']=='evict' and not x['failed'] and x['reconcile_id']==rid for x in (d,q,r))
                and uid==target['uid'] and target['trust']=='REVOKED' and target['action']=='evict'
                and q['resource_version']==d['resource_version']!=r['resource_version']
                and t['method']=='PUT' and t['code']==200 and not t['failed'] and t['reconcile_id']==rid
                and t['path']=='/apis/trust.trustgap.io/v1alpha1/namespaces/'+ns+'/artifacttrustassessments/p14-work/status'
                and d['mono_ns']<=q['mono_ns']<=t['start_clock_mono_ns']<=t['headers_clock_mono_ns']<=r['mono_ns']):
            continue
        band=joint(outer,[t['start_ns'],t['headers_ns']],[0,target.get('start_utc_ns',outer[1])])
        candidates.append(dict(reconcile_id=rid,uid=uid,request_rv=q['resource_version'],
                  response_rv=r['resource_version'],write_ns=band,decision=d,
                  prior_conflict=z.get('retry_after_conflict'),put=t,actions=z['actions'],
                  persisted_by_get=any(s['result']['rv']==target['rv'] and s['result']['uid']==uid
                     and s['result']['trust']=='REVOKED' for s in observations)))
    return candidates[0] if len(candidates)==1 else None

def validate_audit(calls,records):
    """Événements Kubernetes niveau Metadata, stage ResponseComplete, fournis par la garde."""
    index=defaultdict(list)
    for e in records:
        if e['stage']=='ResponseComplete' and e.get('auditID'):index[e['auditID']].append(e)
    good=[]
    for c in calls:
        key=c.get('audit_id')
        if not key or key not in index:continue
        e=one(index[key],'duplicated audit ID')
        path=e['requestURI'].split('?')[0]
        verb={'PUT':'update','POST':'create','PATCH':'patch'}[c['method']]
        must(e['verb']==verb and path==c['path'] and e['responseStatus']['code']==c['code'],'audit mismatch')
        good.append(c['request_number'])
    return good

def pipeline(result,rows,reads,calls,links,stages,collectors,audit=()):
    timing=result['timing_ns']
    meta=result['namespace']
    t0=timing['t0']
    fs=one((r for r in rows if r['probe']=='publication'),'publication')['stages']
    prev=0
    for name in ('sign_start','signed','before_fsync','after_fsync','committed'):
        a,utc,b=fs[name]
        must(prev<=a<=b and utc>=t0[0],'source monotonic')
        prev=b
    must(fs['after_fsync'][1]<=t0[1] and fs['committed'][1]>=t0[1]-999,'commit marker')
    offsets=[(utc-b,utc-a) for a,utc,b in fs.values()]
    for z in stages:
        offsets.append((z['utc_ns']-z['mono_ns'],z['utc_ns']-z['before_ns']))
    spread=max(hi for lo,hi in offsets)-min(lo for lo,hi in offsets)
    must(spread<=5_000_000,'controller/source clock discontinuity')
    result30=dict(clock_spread_ns=spread,publication_ns=t0,signature_ns=[fs['sign_start'][1],fs['signed'][1]],
                  durable_ns=[fs['before_fsync'][1],fs['after_fsync'][1]],observer_ns=timing['availability'])
    statuses=[r for r in rows if r['probe']=='ata']
    uid=statuses[0]['result']['uid']
    changed=next((x for x in statuses if x['result']['trust']=='REVOKED'),None)
    parts=[x for x in rows if x['probe']=='status_watch']
    anchor=one((s for s in statuses if s['event']==parts[0]['anchor']),'anchor') if parts else None
    first,mode=watch_target(parts,anchor,uid)
    result30.update(watch=mode,status_409=sum(z['evidence']=='conflict' for z in links),
                    status_attribution='no_transition',put=None)
    records={r['request_id']:r for r in collectors}
    must(len(records)==len(collectors),'duplicate collector')
    must(len({t['request_number'] for t in calls})==len(calls),'duplicate request number')
    by=defaultdict(list)
    for s in stages:
        must(s['before_ns']<=s['mono_ns'],'stage clock')
        by[s['reconcile_id'],s['phase']].append(s)
    verified=[]
    for readout in reads:
        if readout['status']!='OK' or readout['record']['statement']['version']!=2:continue
        q=readout.get('request_id')
        if not q or q not in records:continue
        coll=records[q]
        rid=coll['reconcile_id']
        if coll['failed']:continue
        v=one((z for z in by[rid,'verified'] if z['request_id']==q),'verified response')
        entry=one(by[rid,'entry'],'reconciliation entry')
        before=one(by[rid,'cache'],'cache read')
        must(before['uid']==uid and before['resource_version'] and before['name']==entry['name']=='p14-work'
             and v['state']=='revoked' and entry['mono_ns']<=before['before_ns']<=before['mono_ns']
             <=coll['start_mono_ns']<=readout['start']['mono_ns']<=v['mono_ns']<=coll['end_mono_ns'],
             'read chronology')
        verified.append((v['mono_ns'],dict(reconcile_id=rid,request_id=q,entry=entry,cache=before,
             received_ns=[readout['start']['utc_ns'],readout['end']['utc_ns']],verified=v,collector=coll)))
    verified.sort(key=lambda t:t[0])
    result30['first_verified']=verified[0][1] if verified else None
    # Une décision liée à un appel ne suffit pas à attribuer un PUT au RV finalement vu.
    chains=[]
    for z in links:
        if z['uid']!=uid:continue
        d=z.get('decision')
        q=z.get('request')
        if not (d or q) or (d or q)['state']!='REVOKED':continue
        rid=z['reconcile_id']
        rec=next((x for _,x in verified if x['reconcile_id']==rid),None)
        apply=by[rid,'apply']
        actions=[x for x in z['actions'] if x['method']=='PATCH' or x['path'].endswith('/eviction')]
        if d:
            must(d['uid']==uid and d['name']=='p14-work' and d['action']=='evict','decision scope')
            start=one(apply,'apply stage')
            must(start['uid']==uid and start['resource_version']==d['resource_version']
                    and start['mono_ns']>=d['mono_ns'],'apply identity')
            if rec:
                must(rec['cache']['resource_version']==d['resource_version'] and
                    rec['verified']['mono_ns']<=d['mono_ns'],'cache decision')
        chains.append(dict(reconcile_id=rid,verified_this_reconcile=bool(rec),decision=d,
                 application=apply,actions=actions,request=q,response=z.get('response'),
                 result=z['evidence'],retry=z.get('retry_after_conflict')))
    result30['reconciliations']=chains
    if not changed:return result30
    must(verified,'no matching source request')
    outer=timing['state_outer_interval']
    # Aucun resserrement sur simple proximité de dates. GET sert aussi de contrôle de persistance.
    seen=first or changed['result']
    link=transport_status(links,uid,seen,meta,outer,statuses)
    result30.update(state_ns=outer,first_seen_ns=[changed['start_utc_ns'],changed['end_utc_ns']],
                    status_attribution='GET_bounds')
    actions=[c for c in calls if c.get('reconcile_id') and c['start_ns']>=t0[0] and (
              c['path']=='/apis/apps/v1/namespaces/'+meta+'/deployments/p14-work' and c['method']=='PATCH'
              or c['path'].startswith('/api/v1/namespaces/'+meta+'/pods/') and
              c['method']=='POST' and c['path'].endswith('/eviction'))]
    result30.update(all_actions=actions,read_and_write_same_reconcile=None)
    if link and not first:
        seen_get=one([s for s in statuses if s['event']==changed['event']],'changed GET')
        idx=statuses.index(seen_get)
        if idx==0 or statuses[idx-1]['result']['rv']!=link['request_rv']:
            link=None
    if link:
        rid=link['reconcile_id']
        matches=[x for _,x in verified if x['reconcile_id']==rid]
        must(len(matches)<=1,'ambiguous source in reconcile')
        rec=matches[0] if matches else None
        cache=one(by[rid,'cache'],'cache of attributed write')
        apply=one(by[rid,'apply'],'apply start')
        must(apply['uid']==uid and apply['state']=='evict' and
             cache['uid']==uid and apply['resource_version']==cache['resource_version']==link['request_rv']
             and (rec['verified']['mono_ns'] if rec else cache['mono_ns'])<=link['decision']['mono_ns']<=apply['before_ns']
             <=apply['mono_ns']<=link['put']['start_clock_mono_ns'],'action chronology')
        mine=[a for a in actions if a['reconcile_id']==rid]
        for c in mine:
            must(apply['mono_ns']<=c['start_clock_mono_ns']<=c['headers_clock_mono_ns']
                     <=link['put']['start_clock_mono_ns'],'action outside reconcile')
        result30.update(state_ns=link['write_ns'],status_attribution='watch_put' if first else 'get_put',
             put=link,read_for_write=rec,apply=apply,
             read_and_write_same_reconcile=bool(rec and rid==verified[0][1]['reconcile_id']),
             actions_for_write=mine)
    selected=actions+([link['put']] if link else [])
    result30.update(audit_matched=validate_audit(selected,audit),audit_n=len(selected))
    return result30

def cpu(rows,bindings,clocks,origin,landmarks):
    """Compteurs appariés par identité, aucun zéro imputé en cas de donnée manquante."""
    previous={}
    pid_ticks=defaultdict(set)
    observed=Counter()
    changes=[]
    def record(kind,key,value,bounds,initial):
        must(type(value) is int and value>=0,'bad CPU counter')
        observed[kind]+=1
        if key in previous:
            before,interval=previous[key]
            must(value>=before,'CPU counter regressed')
            if value>before and bounds[0]>=interval[1]:
                changes.append(dict(kind=kind,initial=initial,delta=value-before,
                    start_ns=split(interval,origin),end_ns=split(bounds,origin),
                    after=[k for k,t in landmarks.items() if t and interval[0]>t[1]]))
        previous[key]=value,bounds
    for row in sorted([r for r in rows if r['probe'] in ('bind','linux')],key=lambda r:(r['host'],r['start_ns'])):
        if row['state']=='UNKNOWN' or row['end_ns']-row['start_ns']>750_000_000:continue
        host,boot=row['host'],row['boot']
        offset=clocks[host,boot]
        stamp=[row['start_utc_ns']+offset[0],row['end_utc_ns']+offset[1]]
        must(stamp[0]<=stamp[1],'CPU clock')
        for c in row['items']:
            b=bindings[c['cid']]
            must(b['uid']==c['uid'] and host==b['host'] and b['inode']==c['inode'],'CPU scope')
            key=(host,boot,c['uid'],c['cid'],c['inode'])
            if c['usage_usec'] is not None:
                record('cgroup_usec',key,c['usage_usec'],stamp,b['initial'])
            elif not c['cgroup_removed']:observed['missing_usage']+=1
            for proc in c['processes']:
                pid_ticks[host,boot,proc['pid']].add(proc['start_ticks'])
                if proc['cpu'] is None:
                    observed['missing_process']+=1
                    continue
                for field in ('user_ticks','system_ticks'):
                    record(proc['role']+'_'+field,key+(proc['pid'],proc['start_ticks'],field),
                           proc['cpu'][field],stamp,b['initial'])
    return dict(observed=dict(observed),positive_deltas=changes,
                reused_pid_numbers=sum(len(v)>1 for v in pid_ticks.values()))

def service(rows,profile,baseline,t0,landmarks):
    samples=[r for r in rows if r['probe']=='http_uid']
    if not profile.startswith('http'):
        must(not samples,'pollution of sleeper')
        return dict(active_endpoint=False,success=None)
    known={(o['pod'],o['uid']) for r in rows if r['probe']=='api' for o in r.get('items') or []}
    ready=Counter()
    responses=[]
    for r in samples:
        must((r['pod'],r['uid']) in known and r['end_ns']>=r['start_ns'],'probe scope')
        if not r['match']:continue
        must(r['code']==200 and not r['error'],'bad matched response')
        if r['end_utc_ns']<t0[0]:ready[r['uid']]+=1
        responses.append(dict(bounds=split([r['start_utc_ns'],r['end_utc_ns']],t0),
           initial=any(c['uid']==r['uid'] for c in baseline),
           after=[k for k,t in landmarks.items() if t and r['start_utc_ns']>t[1]]))
    must(all(ready[v['uid']]>=3 for v in baseline),'witness not responding before publication')
    return dict(active_endpoint=True,attempts=len(samples),success=len(responses),responses=responses)

def synchronized(streams,clocks):
    """Première intersection des séquences CRI négatives stables sur les deux nœuds."""
    histories={}
    for (probe,host),items in streams.items():
        if probe!='cri':continue
        periods=[]
        prev=None
        current=None
        for r in items:
            offset=clocks[host,r['boot']]
            t=[r['start_utc_ns']+offset[0],r['end_utc_ns']+offset[1]]
            if prev and any(r[q]-prev[q]>750_000_000 for q in ('start_ns','end_ns')):current=None
            prev=r
            if (r['state']!='ABSENT' or r['error'] or r['rc']!=0 or
                not 0<=r['end_ns']-r['start_ns']<=750_000_000 or t[0]>t[1]):
                current=None
                continue
            if current is None:
                current=[]
                periods.append(current)
            current.append(t)
        histories[host]=periods
    must(len(histories)==2,'two CRI workers required')
    left,right=histories.values()
    candidates=[]
    for a in left:
        for b in right:
            first=[max(v) for v in zip(a[0],b[0])]
            threshold=first[1]+1_000_000_000
            conf=[next((x for x in side if x[0]>=threshold),None) for side in (a,b)]
            if not all(conf):continue
            confirmed=[max(v) for v in zip(*conf)]
            # Exiger que la séquence de l'autre worker soit encore couverte
            # à l'instant de la dernière confirmation, même en cas de retour.
            if min(a[-1][0],b[-1][0])<confirmed[1]:continue
            candidates.append(dict(first=first,confirmed=confirmed))
    return min(candidates,key=lambda x:x['confirmed'][1],default=None)

def verify_instrument(mod,entry,attempt,*,audit=()):
    """Rejouer les données closes avec le module src.p14_replay épinglé par l'appelant."""
    root=mod.live.ROOT
    pilot=entry['phase']=='qualification'
    result=mod.replay(attempt,pilot=pilot)
    must(result['validation']['matched'],'journal / summary mismatch')
    must(result['series']==entry['serie'] and result['block']==entry['block'] and
         result['profile']==entry['profile'] and not result['long'],'wrong plan')
    path=root/('pilots' if pilot else 'raw')/attempt
    rows=list(mod.events(path/'raw.jsonl'))
    end=mod.one(rows,'observation_end')
    before=[r for r in rows if r['seq']<end['seq']]
    armed=mod.one(rows,'armed')
    baseline=armed['baseline']
    must({o['node'] for o in baseline}=={mod.trial.NODES[entry['worker']-1]},'wrong placement')
    planned=mod.one(rows,'plan')
    _,dep,ata=mod.trial.manifests(result['namespace'],entry['profile'],entry['block'],False,'')
    must(dep==planned['dep'] and ata==planned['ata'],'manifest mismatch')
    samples=mod.streams_from(before,armed)
    clocks=mod.clock_bounds(rows,armed)
    must(all(d[1]-d[0]<=5_000_000 for d in clocks.values()),'clock uncertainty > 5 ms')
    cri=synchronized(samples,clocks)
    views=result['observers']
    t0=result['timing_ns']['t0']
    mark={'api':views['api']['confirmed'],'cri':cri and cri['confirmed'],
          'initial':views['initial_stop']['cessation'],'global':result['global_stop']['cessation']}
    report=cpu(before,result['bindings'],clocks,t0,mark)
    app=service(before,entry['profile'],baseline,t0,mark)
    logs=lambda name:list(read(root/'logs'/(attempt+'-'+name+'.jsonl')))
    sent,_=mod.check_source(path,attempt)
    calls=logs('transport')
    links=mod.trial.status_join.join(logs('status'),calls)
    timeline=pipeline(result,rows,sent,calls,links,logs('stages'),logs('collector'),audit)
    result['v30']=dict(cpu=report,application=app,cri_both=cri,events=timeline)
    return result
