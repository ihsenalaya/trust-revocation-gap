"""Private, read-only extension of the independent C09 replay. No cluster calls."""
from pathlib import Path
from collections import Counter
import argparse, json, types

HERE=Path(__file__).resolve().parent
def mod(path,body):
    m=types.ModuleType('renewal120_'+path.stem)
    m.__file__=str(path)
    exec(compile(body,str(path),'exec'),m.__dict__)
    return m

prep=mod(HERE/'prepare.py',(HERE/'prepare.py').read_bytes())
need=prep.need
NS=10**9
def one(s,a,b):
    need(s.count(a)==1,'pinned code mismatch')
    return s.replace(a,b)

def load():
    p=HERE.parent/'second'/'replay.py'
    s=prep.pinned(p,'bdc0cec3519e9b264c82181fe0622128d29d0d9aa24b5863ae8b923780a88468')
    s=s.replace("d/'log-drive", "d/'log-drive120").replace("d/'log-start'", "d/'log-resume'")
    # All checks and the eight flows are retained. Only the planned length changed.
    s=one(s,'    # Only the body\'\'\')', '''    replace("p['duration_s']==80", "p['duration_s']==192")
    # Only the body'''+ "''')")
    s=one(s,"    x.signed=signed","""    x.signed=signed
    x.traces=[]
    old_transport=x.transport
    def track(plan,logs,rows,*a):
        x.traces.extend(rows)
        return old_transport(plan,logs,rows,*a)
    x.transport=track""")
    s=one(s,'    return res\n','''    res['renewal120']=extra(d,commits,x,get('plan'),res,signed)
    return res
''')
    m=mod(p,s)
    m.extra=extra
    return m

def stream_summary(rows,origin,t0,eps):
    rows=sorted(rows,key=lambda x:x['seq'])
    # Only completed pre-T0 operations, per transport stream.
    early=[x for x in rows if x['attempt_ns']<t0-eps and x['result_ns']<t0-eps]
    ok=lambda x:x['outcome']=='ok'
    outages=[]
    for i,x in enumerate(early):
        if ok(x) or i and not ok(early[i-1]): continue
        j=next((k for k in range(i+1,len(early)) if ok(early[k])),len(early))
        nxt=early[j] if j<len(early) else None
        outages.append(dict(first=x['seq'],failed=j-i,first_start_ns=x['attempt_ns']-origin,
           recovery_seq=nxt['seq'] if nxt else None,
           observed_recovery_ns=nxt['result_ns']-x['attempt_ns'] if nxt else None,
           right_censored=nxt is None))
    return dict(pre=len(early),failures=sum(not ok(x) for x in early),episodes=outages,
                start_ns=rows[0]['attempt_ns']-origin,
                observed_pre_span_ns=(early[-1]['result_ns']-early[0]['attempt_ns']) if early else None,
                full=len(rows),full_failures=sum(not ok(x) for x in rows))

def summarize(x,rows,commits,p,res):
    ev=x.signed_events
    origin=p['start_ns']
    t0=origin+res['timing']['T0_since_origin_ns']
    ns=120*NS
    eps=x.EPS
    need(t0-origin>ns+eps,'short measurement horizon')
    seen=[z for z in ev if origin+eps<z['utc_ns']<t0-eps]
    need(seen,'missing renewal receipts')
    renewals=[z for z in commits if z['pre'][1]>origin+eps and z['post'][1]<t0-eps and
              json.loads(z['data']['record'])['State']=='TRUSTED']
    known={z['generation']:z for z in commits}
    lagged=[]
    for z in seen:
        if not z['allow']:continue
        # The controller and agent identities and boot are checked by examine().
        k=z['generation']
        if k+1 in known and known[k+1]['post'][2]<z['mono_lo_ns']:
            lagged.append(z['seq'])
    flows={}
    for a,b in x.v.PAIRS:
        for mode in x.v.MODES:
            selected=[z for z in rows if (z['src'],z['dst'],z['mode'])==(a,b,mode)]
            key='_'.join((a,b,mode))
            need(len(selected)==192*4,'coverage')
            flows[key]=stream_summary(selected,origin,t0,eps)
            need(flows[key]['failures']==len(res['transport']['flows'][key]['pre_losses']),'pre-T0 count')
    def aggregate(role):
        sub=[v for k,v in flows.items() if role in k]
        need(len(sub)==4,'directions')
        return dict(pre=sum(v['pre'] for v in sub),pre_failures=sum(v['failures'] for v in sub),
                    pre_interruptions=sum(len(v['episodes']) for v in sub),
                    pre_recovered=sum(not o['right_censored'] for v in sub for o in v['episodes']),
                    full=sum(v['full'] for v in sub),full_failures=sum(v['full_failures'] for v in sub))
    first=next(z for z in commits if json.loads(z['data']['record'])['State']=='TRUSTED')
    grants=[z for z in ev if z['allow']]
    need(grants,'no signed activation')
    return dict(variant='renewal120',duration_s=192,nominal_before_withdrawal_s=122,
             first_trusted_cas_to_probe_origin_ns=[origin-first['post'][1],origin-first['pre'][1]],
             first_signed_allow_sample_to_origin_ns=origin-grants[0]['utc_ns'],
             pre_T0_samples=len(seen), pre_T0_trusted_commits=len(renewals),
             pre_T0_pending_generations=sorted({z['generation'] for z in seen if z['pending']}),
             pre_T0_unavailable=sum(z['reason']=='decision_unavailable' for z in seen),
             pre_T0_expired_samples=sum(z['expired'] for z in seen),
             pre_T0_agent_reasons=dict(Counter(z['reason'] for z in seen)),
             pre_T0_allow_samples_after_newer_cas=lagged,
             at_least_120s_by_stream=all((v['observed_pre_span_ns'] or 0)>ns+eps for v in flows.values()),
             target=aggregate('target'),witness=aggregate('witness'),streams=flows,
             caveats=['lagged authorization sampled after newer CAS is not evidence of packet delivery',
                      'loss bursts use contiguous failed operations per stream; no per-packet attribution',
                      'probe window starts after the initial grant, pod admission, attachment and plan projection'])

def extra(d,commits,x,p,res,signed):
    for k,v in prep.files(d).items():
        need((d/k).read_bytes()==v.encode(),'altered protocol input')
    start=d/'log-resume'
    need(json.loads((start/'resume-input.json').read_bytes())==prep.incident(d),'prior incident receipt')
    j,a,ch=json.loads((start/'unknown.json').read_bytes())
    cfg,inv=(json.loads((d/(k+'.json')).read_bytes()) for k in ('settings','inventory'))
    rec=signed.verify(j,cfg,inv)
    need(j=={k:commits[0][k] for k in ('uid','rv','data')} and
         rec['State']=='Unknown' and rec['Generation']==1 and rec['Version']==0 and
         j['data']['record']==a['data']['record'] and ch['data']['generation']=='1' and
         ch['data']['state']=='Unknown' and ch['data']['operational']=='applied','starting fence')
    for key,u in [('trg31-anchor',a),('trg31-decision',ch)]:
        live=json.loads((d/'reassembled'/'capture'/(key+'.json')).read_bytes())
        need(u['uid']==live['metadata']['uid'],'continuation object UID')
    out=summarize(x,x.traces,commits,p,res)
    out.update(variant='renewal120-b01',incident_sha256=prep.ORIGIN)
    return out

if __name__=='__main__':
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument('directory',type=Path)
    args.add_argument('--copies',nargs=2,required=True)
    args.add_argument('--prefix',nargs=2,required=True)
    o=args.parse_args()
    print(json.dumps(load().inspect(o.directory,o.copies,o.prefix),allow_nan=False,sort_keys=True))
