"""Projection des journaux P1/P4 puis audit hors ligne. Aucune dépendance cluster."""
import argparse,csv,gzip,hashlib,json
from collections import Counter,defaultdict
from pathlib import Path
from statistics import median

NS=10**9
HERE=Path(__file__).resolve().parent
def check(ok,why='inconsistent trial'):
    if not ok:raise ValueError(why)
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def js(path):return json.loads(path.read_text())
def csvrows(path):
    with path.open(newline='') as f:return list(csv.DictReader(f))
def records(path):
    with path.open() as f:
        for line in f:
            check(line.endswith('\n'),'incomplete journal')
            yield json.loads(line)
def write(path,data):
    with path.open('x') as out:json.dump(data,out,sort_keys=True,separators=(',',':'),allow_nan=False);out.write('\n')
def one(rows):
    v,=rows
    return v
def signed_order(a,b):
    if not a or not b:return 'absent'
    return 'before' if a[1]<b[0] else 'after' if b[1]<a[0] else 'overlap'
def relative(band,w):
    if not band:return None
    return [round((band[0]-w)/NS,9),round(band[1]/NS,9)]
def subset_files(root):
    return [root/'evidence'/x for x in ('Coverage.csv','Attempts.csv')]+[root/'kindnet/preuves/d6'/x for x in ('observations.json','status.json')]
def public(root):
    coverage,attempts,obs,status=subset_files(root)
    cov=[r for r in csvrows(coverage) if r['serie'] in ('p1','p4')]
    logs=[r for r in csvrows(attempts) if r['series'] in ('p1','p4') and r['stage']=='main']
    check(len(cov)==100==len({r['id'] for r in cov})==len({r['tentative'] for r in cov}))
    result={}
    for c in cov:
        a=one(r for r in logs if r['attempt']==c['tentative'])
        check(a['outcome']==c['issue'] and a['trial']==c['id'] and a['protocol']==c['protocole'])
        key=c['id']
        phase='ref' if c['version']!='2.2-kind' else 'main'
        check(c['version'] in ('1.0','1.1','2.2-kind'))
        strata=phase+('_short' if c['serie']=='p4' else '_long')
        profile=key.split('-')[-1] if c['serie']=='p4' else 'grace0'
        result[key]=dict(id=key,version=c['version'],status=c['issue'],reason=a['reason'],attempt=a['attempt'],
                         retry=bool(a['retry_of']),profile=profile,block=int(c['bloc']),stratum=strata)
    previous=js(obs); transitions=js(status)['rows']
    for info in result.values():
        def same(r):
            return all(r[k]==info[k] for k in ('block','profile','stratum'))
        prior=one(x for x in previous if same(x))
        check(prior['status']==info['status'] and prior['recovered']==info['retry'])
        info['prior']=prior
        info['transitions']=None if info['version']!='2.2-kind' else one(x for x in transitions if same(x))
    return result

def project_trial(root,info):
    name=info['attempt']
    path=root/'raw'/name
    check(path.parent==root/'raw' and path.resolve()==path and path.is_dir())
    files=[path/'summary.json',root/'logs'/(name+'-transport.jsonl')]
    j=js(files[0])
    check(j['attempt']==name and j['status']==info['status'] and j['complete'] and j['profile']==info['profile'])
    raw=path/'raw.jsonl'
    if raw.exists():data=raw.read_bytes()
    else:
        raw=path/'raw.jsonl.gz'
        data=gzip.decompress(raw.read_bytes())
        check(hashlib.sha256(data).hexdigest()==(path/'raw.jsonl.sha256').read_text().split()[0],'raw checksum')
    files.append(raw)
    ev=[json.loads(line) for line in data.splitlines()]
    check(ev[-1]['probe']=='finished' and all(v['seq']==n and v['attempt']==name for n,v in enumerate(ev,1)))
    start=one(r for r in ev if r['probe']=='armed')
    end=one(r for r in ev if r['probe']=='observation_end')
    init={p['uid'] for p in start['baseline']}
    root_rs=one(set(p['rs_uid'] for p in start['baseline']))
    check(len(init)==2 and root_rs)
    timing=j['timing_ns']
    t0,upper=timing['t0']
    clocks={(r['host'],r['boot']):r['offset_bounds_ns'] for r in j['observers']['clocks']}
    def bounds(r):
        low,high=clocks[r['host'],r['boot']]
        return [r['start_utc_ns']+low-t0,r['end_utc_ns']+high-t0]
    def rel(v):return [a-t0 for a in v] if v else None
    out=dict(id=info['id'],w=upper-t0,state=rel(timing['t_state']),api=rel(j['observers']['api']['confirmed']),
             cri=rel(j['observers']['cri']['confirmed']),n_events=len(ev))
    revoked=next(v for v in ev if v['probe']=='ata' and v['result']['trust']=='REVOKED')
    check(revoked['result']['action']=='evict')
    out['observed']=bounds(revoked)
    api=defaultdict(list); cri=defaultdict(list);linux=defaultdict(list)
    by_name=defaultdict(set); owners=defaultdict(list); live=set()
    roles=defaultdict(set)
    for v in ev:
        kind=v['probe']
        if kind not in ('api','cri','bind','linux','owners') or v['state']=='UNKNOWN':continue
        check(v['rc']==0 and not v['error'])
        when=bounds(v)
        for obj in v.get('items') or []:
            u=obj['uid']
            if kind=='owners':
                if obj['kind']=='replicasets':check(obj['uid']==root_rs)
                owners[obj['kind']].append((when,obj))
                continue
            by_name[obj['pod']].add(u)
            if obj['running']:live.add(u)
            if kind=='api':
                check(obj['running']==(obj['phase']=='Running') and obj['scoped'] and obj['rs_uid']==root_rs)
                api[u].append((when,obj))
            elif obj['running'] and kind=='cri':cri[u].append((when,obj))
            elif obj['running'] and kind in ('bind','linux'):
                check(obj['cid'] in obj['cgroup'] and u in obj['cgroup'].replace('_','-')
                      and obj['inode']>0 and obj['init_pid']>0 and obj['processes'])
                for proc in obj['processes']:
                    check(proc['nspid'][0]==proc['pid'] and int(proc['start_ticks'])>0)
                    roles[u].add(proc['role'])
                linux[u].append((when,obj))
    check(all(len(s)==1 for s in by_name.values()))
    actual=live-init
    check(actual==set(j['observers']['replacement_uids']) and (bool(actual)==(j['status']=='failed')))
    check(len(actual)<=1 and len(set(api)-init)<=1)
    check(len((set(api)|live)-init)<=1)
    out.update(api_new=len(set(api)-init),running_new=len(actual),events=[],replacement=None)
    last_api=[v for v in ev if v['probe']=='api' and v['state']!='UNKNOWN']
    out['api_final_running']=any(v['running'] for v in last_api[-1]['items'])
    for owner,key in [('deployments','zero_dep'),('replicasets','zero_rs')]:
        moments=[when for when,o in owners[owner] if o['desired']==0 and
                 (owner=='replicasets' or o['evict_scale_zero']=='true')]
        out[key]=moments[0] if moments else None
        out[key+'_final']=owners[owner][-1][1]['desired']
    for uid in (set(api)|live)-init:
        def band(group):return [group[0][0],group[-1][0]] if group else [None,None]
        current=api.get(uid,[])
        runs=[v for v in current if v[1]['running']]
        ready=[v for v in current if v[1]['ready']]
        pending=[v for v in current if v[1]['phase']=='Pending']
        deleting=[v for v in current if v[1]['deleting']]
        check(all(p[1]['cid'] for p in runs))
        cids={v['cid'] for _,v in runs+cri[uid]+linux[uid]}
        check(len(cids)<=1,'CID drift')
        out['replacement']=dict(first=current[0][0] if current else None,last=current[-1][0] if current else None,pending=len(pending),
            deletion=deleting[0][0] if deleting else None,
            api=band(runs),ready=band(ready),cri=band(cri[uid]),linux=band(sorted(linux[uid],key=lambda v:v[0])),
            n_api=len(runs),n_cri=len(cri[uid]),n_linux=len(linux[uid]),roles=sorted(roles[uid]),
            ready_without_deletion=sum(not o['deleting'] for _,o in ready),
            running_without_deletion=sum(not o['deleting'] for _,o in runs),
            last_phase=current[-1][1]['phase'] if current else None)
    out['last_api']=bounds(last_api[-1])
    out['poststop_running']=any(v['state']=='PRESENT' for v in ev if v['seq']>end['seq'] and v['probe'] in ('api','cri','linux','bind'))
    for k in ('linux','cri','api'):
        store={'api':api,'cri':cri,'linux':linux}[k]
        origin=[stamp for uid in init for stamp,o in store[uid] if o['running']]
        out[k+'_last_initial']=max(origin)
    namespace=j['namespace']
    transport=list(records(files[1]))
    deploy='/apis/apps/v1/namespaces/'+namespace+'/deployments/p14-work'
    status='/apis/trust.trustgap.io/v1alpha1/namespaces/'+namespace+'/artifacttrustassessments/p14-work/status'
    pods='/api/v1/namespaces/'+namespace+'/pods/'
    recent=info['version']=='2.2-kind'
    stamps=defaultdict(dict)
    if recent:
        files.append(root/'logs'/(name+'-status.jsonl'))
        for st in records(files[-1]):
            check(st['uid']==revoked['result']['uid'] and st['phase'] not in stamps[st['reconcile_id']])
            stamps[st['reconcile_id']][st['phase']]=st
    recs={}
    for t in sorted(transport,key=lambda c:c['start_ns']):
        if t['start_ns']<t0:continue
        path=t['path']; method=t['method']
        if path==deploy and method=='PATCH':kind='scale'
        elif path.startswith(pods) and path.endswith('/eviction') and method=='POST':
            uid=one(by_name[path.split('/')[-2]]) if path.split('/')[-2] in by_name else None
            kind='initial' if uid in init else 'replacement' if uid else 'unknown'
        elif path==status and method=='PUT':kind='status'
        else:continue
        rid=t.get('reconcile_id')
        number=recs.setdefault(rid,len(recs)+1) if rid else None
        linked=False; decision=False; rv_match=False
        if recent and kind=='status':
            req,res=(stamps[rid][k] for k in ('request','response'))
            check(req['mono_ns']<=t['start_clock_mono_ns']<=t['headers_clock_mono_ns']<=res['mono_ns'])
            decision='decision' in stamps[rid]
            linked=req['state']=='REVOKED' and req['action']=='evict' and res['uid']==req['uid']
            rv_match=t['code']==200 and res['resource_version']==revoked['result']['rv']!=req['resource_version']
            if t['code']==409:check(res['failed'])
        out['events'].append(dict(type=kind,code=t['code'],rec=number,linked=linked,decision=decision,
                                  seen_rv=rv_match,t=rel([t['start_ns'],t['headers_ns']])))
    check(all(x['t'][0]<=x['t'][1] for x in out['events']))
    if recent:
        # Lien au même UID d'assessment et aux versions demandées/renvoyées.
        for x in out['events']:
            if x['type']!='status' or x['code']!=409:continue
            bad=one(k for k,v in recs.items() if v==x['rec'])
            rv=stamps[bad]['request']['resource_version']
            x['same_request_as']=[recs[rid] for rid,g in stamps.items() if rid in recs and rid!=bad
                and g.get('request',{}).get('resource_version')==rv
                and g.get('request',{}).get('mono_ns',10**30)<stamps[bad]['request']['mono_ns']]
            x['prior_written_by']=[recs[rid] for rid,g in stamps.items() if rid in recs and rid!=bad
                and g.get('response',{}).get('resource_version')==rv and not g['response']['failed']
                and g['response']['mono_ns']<stamps[bad]['request']['mono_ns']]
    out['files']=[digest(p) for p in files]
    return out

def project(v3,base,cont,dest):
    evidence=public(v3)
    output=[]
    for info in evidence.values():
        try:output.append(project_trial(base if info['version']!='2.2-kind' else cont,info))
        except Exception as exc:raise ValueError(info['id']) from exc
    write(dest,dict(inputs=[digest(x) for x in subset_files(v3)],trials=output))

def replay(v3,inputs,dest):
    evidence=public(v3)
    bundle=js(inputs)
    check(bundle['inputs']==[digest(x) for x in subset_files(v3)],'historical receipt drift')
    allrows=bundle['trials']
    check(len(allrows)==len(evidence) and {r['id'] for r in allrows}==set(evidence),'coverage')
    rows=[];detail=[];counter=Counter()
    for x in allrows:
        hist=evidence[x['id']]
        w=x['w']; prior=hist['prior']; proof=hist['transitions']
        newer=proof is not None
        check(w==prior['width_ns'] and relative(x['api'],w)==[v/NS for v in prior['api_confirmed_minus_t0']])
        check(relative(x['cri'],w)==[v/NS for v in prior['cri_confirmed_minus_t0']])
        check(relative(x['state'],w)==[v/NS for v in prior['state']])
        check(x['zero_dep'] and x['zero_rs'] and not x['zero_dep_final'] and not x['zero_rs_final'],'scale-zero')
        events=x['events']
        for z in events:counter[z['type']+'_'+str(z['code'])]+=1
        scale=[v for v in events if v['type']=='scale']
        initial=[v for v in events if v['type']=='initial']
        evicted=[v for v in events if v['type']=='replacement']
        statuses=[v for v in events if v['type']=='status']
        conflict=[v for v in statuses if v['code']==409]
        check(scale[0]['code']==200 and len(initial)>=2 and scale[0]['t'][1]<=initial[0]['t'][0],'order')
        check(not any(v['type']=='unknown' for v in events),'unknown pod name')
        matched=[v for v in statuses if v['seen_rv']]
        if newer:
            check(len(conflict)==proof['conflicts'] and len(matched)==1)
            check(proof['linked']==matched[0]['decision'])
            for bad in conflict:
                prev=[u for u in statuses if u['rec'] in bad['same_request_as'] and u['code']==200]
                check(bad['linked'] and prev and prev[0]['t'][1]<=bad['t'][0],'unmatched conflict')
        rep=x['replacement']
        def at(kind):
            return rep[kind] if rep else [None,None]
        running,cri,linux,ready=map(at,('api','cri','linux','ready'))
        active=bool(running[0] or cri[0] or linux[0])
        check(active==bool(x['running_new'])==bool(prior['replacement_uids'])==(hist['status']=='failed'),'verdict')
        check(bool(rep and rep['first'])==bool(x['api_new']),'uid')
        check(not evicted or rep and rep['first'],'POST target scope')
        check(all(z['t'][0]<=z['t'][1] for z in events))
        for view in ('api','cri'):
            evidence_after=bool(linux[1] and linux[1][0]>x[view][1])
            check(evidence_after==(prior[view+'_group'] in ('replacement','both')),'presence history')
        new_api=rep and rep['first']
        def later(mark):return int(bool(linux[1] and linux[1][0]>mark[1]))
        def stamp(t):return relative(t,w)
        row=dict(trial=x['id'],series=hist['stratum'],profile=hist['profile'],verdict=hist['status'],
             retry=int(hist['retry']),uid_other=int(bool(rep)),api_other=x['api_new'],running=int(bool(running[0])),
             ready=int(bool(ready[0])),ready_nondeleting=int(bool(rep and rep['ready_without_deletion'])),
             running_nondeleting=int(bool(rep and rep['running_without_deletion'])),
             cri=int(bool(cri[0])),linux=int(bool(linux[0])),global_confirmed=prior['global_confirmed'],
             linux_after_state=later(x['state']),linux_after_api=later(x['api']),linux_after_cri=later(x['cri']),
             linux_after_dep_zero=later(x['zero_dep']),linux_after_rs_zero=later(x['zero_rs']),
             linux_after_last_post=later(max(v['t'] for v in initial+evicted)),
             api_still_running=int(x['api_final_running']),poststop=int(x['poststop_running']),
             api_returns=int(bool(running[1] and running[1][0]>x['api'][1])),
             first_ready_after_api=int(bool(ready[0] and ready[0][0]>x['api'][1])),
             first_ready_after_state=int(bool(ready[0] and ready[0][0]>x['state'][1])),
             first_ready_after_own_post=int(bool(evicted and ready[0] and ready[0][0]>evicted[-1]['t'][1])),
             first_running_after_own_post=int(bool(evicted and running[0] and running[0][0]>evicted[-1]['t'][1])),
             first_linux_after_own_post=int(bool(evicted and linux[0] and linux[0][0]>evicted[-1]['t'][1])),
             other_first_observed_after_scale=int(bool(new_api and new_api[0]>scale[0]['t'][1])),
             first_two_201=int(all(y['code']==201 for y in initial[:2])),
             patch_count=len(scale),initial_201=sum(z['code']==201 for z in initial),
             initial_404=sum(z['code']==404 for z in initial),replacement_201=sum(z['code']==201 for z in evicted),
             status_409=len(conflict),conflict_with_decision=sum(v['decision'] for v in conflict) if newer else None,
             first_get_link=('decision' if matched[0]['decision'] else 'rewrite') if matched else 'unavailable',
             first_uid_vs_first_conflict=signed_order(new_api,conflict[0]['t']) if conflict else 'none',
             useful_capacity='unmeasured',cpu='unmeasured')
        rows.append(row)
        if conflict or evicted or row['api_still_running'] or active!=bool(x['api_new']):
            detail.append(dict(trial=x['id'],first_other_s=stamp(new_api),
               first_ready_s=stamp(ready[0]),first_deleting_s=stamp(rep and rep['deletion']),first_running_s=stamp(running[0]),last_running_s=stamp(running[1]),
               first_linux_s=stamp(linux[0]),last_linux_s=stamp(linux[1]),
               dep_zero_s=stamp(x['zero_dep']),rs_zero_s=stamp(x['zero_rs']),
               state_s=stamp(x['state']),first_get_s=stamp(x['observed']),
               api_confirm_s=stamp(x['api']),cri_confirm_s=stamp(x['cri']),
               events=[dict(type=z['type'],code=z['code'],rec=z['rec'],decision=z['decision'] if newer else None,
                    same_input_as=z.get('same_request_as'),seen_rv=z['seen_rv'] if newer else None,t_s=stamp(z['t']))
                    for z in events if z['type']!='status' or z['seen_rv'] or z['code']==409 or z['decision'] or
                    z['rec'] in {n for c in conflict for n in c.get('same_request_as',[])}]))
    panels={}
    for key in ['all','1.x','2.2','p4-default','p4-grace0','p4-sigterm','p1','failed','ok']:
        block=[r for r in rows if key in ['all',r['verdict'],'p4-'+r['profile'] if r['series'].endswith('short') else 'p1',
                                        '1.x' if r['series'].startswith('ref') else '2.2']]
        panels[key]=dict(n=len(block),failed=sum(r['verdict']=='failed' for r in block),
            **{name:sum(r[name] for r in block) for name,v in rows[0].items() if type(v) is int},
            trials_409=sum(bool(r['status_409']) for r in block),
            first_uid_order=dict(Counter(r['first_uid_vs_first_conflict'] for r in block)),
            first_get_link=dict(Counter(r['first_get_link'] for r in block)))
    dest.mkdir()
    with (dest/'essais.csv').open('x',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=rows[0],lineterminator='\n')
        writer.writeheader();writer.writerows(rows)
    write(dest/'chronologies.json',detail)
    with (dest/'synthese.json').open('x') as out:
        json.dump(dict(actions=dict(counter),panels=panels,events=sum(x['n_events'] for x in allrows)),out,indent=2,sort_keys=True)
        out.write('\n')
if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('v3',type=Path);a.add_argument('dest',type=Path)
    a.add_argument('--base',type=Path);a.add_argument('--continuation',type=Path)
    a.add_argument('--input',type=Path,default=HERE/'traces.json')
    opts=a.parse_args()
    if opts.base or opts.continuation:
        if not (opts.base and opts.continuation):a.error('two original strata required')
        project(opts.v3,opts.base.resolve(),opts.continuation.resolve(),opts.dest)
    else: replay(opts.v3,opts.input,opts.dest)
