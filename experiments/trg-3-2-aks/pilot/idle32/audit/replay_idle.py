"""C14/C15 offline reader, double re-read of both SHA pairs required."""
import argparse,sys,json,types,re
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import bound as b
from bound import source,tag,suffix,need,old,one,sha,P,read,S,EPS

def rendered(n,loader):
    # Reuse the signed C11/C12 acquisition and traffic checks, with the C09 bootstrap.
    m=b.signed(n)
    suf=suffix(n)
    s=source("live120/replay_live.py")
    s=one(s,"'target-b'","'target"+suf+"'")
    s=one(s,'    if n==12:\n        x.signed','    if n=='+str(n)+':\n        x.signed')
    s=one(s,'if n==12:extra','if n=='+str(n)+':extra')
    s=one(s,"    exec(compile(history,",'''    history=one(history,"prior=signed.verify(previous,conf,inv)['Generation']",
              "need(previous['data']=={'bootstrap':'trg32/v1'},'origin');prior=0")
    exec(compile(history,''')
    s=one(s,"        x.traces.extend(rows)","        x.probe_logs=logs\n        x.traces.extend(rows)")
    s=one(s,'    need(t[\'prefix_sha256\']','    identity(n,cf,i,p,t)\n    need(t[\'prefix_sha256\']')
    s=one(s,"    for pr in p['probes']:",'''    need(set(p['probes'])=={'trg31-controls','trg31-system','trg31-protected'},'all plan UIDs')
    for ns,entry in p['probes'].items():
        pr=dict(entry,ns=ns)''')
    s=one(s,"len({pr['rv'],hold['rv'],after['rv']})==3","pr['rv']==hold['rv'] and pr['rv']!=after['rv']")
    s=s.replace("('-b' if n==12 else '')","'"+suf+"'")
    s=one(s,"suffix='-b' if n==12 else ''","suffix='"+suf+"'")
    s=one(s,"signed=q.r if n==11 else m.signed","signed=m.signed")
    s=one(s,"chain=types.FunctionType(rv.chain.__code__,dict(rv.chain.__globals__,r=signed))","chain=m.chain")
    s=one(s,"proof['initial_generation']==t['prior_generation']","proof['initial_generation']==0")
    s=one(s,"read(d/'basis.json')['own']['ata']['spec']","p['ata']")
    # A fresh journal has no prior local channels. Check their new UIDs against the agent and grant.
    s=one(s,"    for old,live in zip(p['local'],(anchor,channel),strict=True):\n        need((old['name'],old['uid'])==(live['metadata']['name'],live['metadata']['uid']),'local UID')",
          """    for name,live in zip(('trg31-anchor','trg31-decision'),(anchor,channel),strict=True):
        need(live['metadata']['name']==name+'"""+suf+"""' and live['metadata']['uid'],'channel name')""")
    s=one(s,"selected_worker=n-11","selected_worker=n-14")
    s=one(s,"    res['limitations'].append(","    res['idle01']=extra(n,d,x,plan,data)\n    res['limitations'].append(")
    mod=old.mod(P/'live120/replay_live.py',s)
    mod.l=loader
    mod.m=m
    mod.scope=tag
    mod.identity=b.identity
    mod.extra=extra
    return mod

def runtime(n,cf,inv,p,get):
    run=tag(n)
    # Bind the three in-band peers, control plane workloads and observer to their real container IDs.
    images=cf["images"]
    need(p["run"]==run==cf["run"]==inv["run"] and p["duration_s"]==216 and
         p["image"]==images["probe"] and p["image"].endswith("/trg/d32-probes@"+b.DIGEST),'image')
    seen=set()
    ids=set()
    for role,ns in (('target','protected'),('client','controls'),('witness','controls'),
            ('observer','system'),('source','system'),('controller','system'),('agent','system'),('webhook','system')):
        obj=get(role)
        spec,md,status=obj['spec'],obj['metadata'],obj['status']
        container,=spec['containers']
        observed,=status['containerStatuses']
        key='probe' if role in p['peers'] else role
        cid=observed["containerID"]
        need(role not in ('target','client','witness') or key=='probe','missing peer')
        need(md["uid"] and md["uid"] not in seen and md['namespace']=='trg31-'+ns and not md.get('deletionTimestamp')
             and spec['nodeName']==inv['nodes'][0] and status['phase']=='Running' and
             not observed['restartCount'] and 'running' in observed['state'] and observed['ready'] is True
             and cid not in ids and re.fullmatch(r'containerd://[0-9a-f]{64}',cid)
             and observed['name']==container['name'] and container['image']==images[key]
             and observed['imageID'].split('@')[-1]==images[key].split('@')[-1],'runtime '+role)
        if key=='probe':
            peer=p['peers'][role]
            need((peer['uid'],peer['name'],peer['node'],peer['ip'])==
                 (md['uid'],md['name'],spec['nodeName'],status['podIP']) and
                 not container.get('args') and not container.get('command'),'probe binding')
        seen.add(md['uid'])
        ids.add(cid)
    need(len(seen)==len(ids)==8 and len(p["peers"])==3,'runtime identities')
    return len(ids)

def late(logs,s,t,mode,ev):
    """Use monotonic brackets, not UTC subtraction between machines."""
    events={}
    for role,kinds in ((s,('attempt','sent','result','reply')),(t,('received','responded'))):
        for row in logs[role]:
            if row['kind'] not in kinds:continue
            msg=row['data']['message']
            if (msg['src'],msg['dst'],msg['mode'])!=(s,t,mode):continue
            group=events.setdefault(msg['seq'],{})
            need(row['kind'] not in group,'duplicate event')
            group[row['kind']]=row['data']
    need(sorted(events)==list(range(216*4)),'complete schedule')
    result={'received_after_client_failure':0,'echo_after_client_failure':0,'reply_after_client_failure':0,
            'reply_definitely_after_180ms':0,'reply_boundary_180ms':0,'request_write_in_denial':None,
            'received_under_denial':None,'received_after_reopening':None,'sent_echo_after_reopening':None,
            'reply_after_reopening':None,'uncertain_receipt_boundary':None,'response_failed_before_arrival':0,
            'delayed_sequences':[],'sent_during_final_denial_and_received':None}
    target='target' in (s,t)
    if target and ev:
        deny,restore,final=ev
        for key,val in result.items():
            if val is None:result[key]=0
    for seq,row in sorted(events.items()):
        status=row['result']
        start=row['attempt']['begin']
        for field,key in [('received','received'),('responded','echo'),('reply','reply')]:
            if field in row and status['outcome']!='ok' and status['when']['hi']<row[field]['when']['lo']:
                result[key+'_after_client_failure']+=1
        if 'reply' in row:
            reply=row['reply']['when']
            if reply['lo']-start['hi']>180000000:result['reply_definitely_after_180ms']+=1
            elif reply['hi']-start['lo']>180000000:result['reply_boundary_180ms']+=1
        if 'received' in row and status['outcome']=='timeout' and status['when']['hi']<row['received']['when']['lo']:
            result['response_failed_before_arrival']+=1
        if not (target and ev and 'sent' in row):continue
        send=row['sent']
        if send['when']['lo']>final['active_hi_ns'] and 'received' in row:
            result['sent_during_final_denial_and_received']+=1
        if not (send['when']['lo']>deny['active_hi_ns'] and send['after']['hi']<restore['active_lo_ns']):continue
        result['request_write_in_denial']+=1
        if 'received' not in row:continue
        rx=row['received']['when']
        if rx['hi']<restore['active_lo_ns']:
            result['received_under_denial']+=1
        elif rx['lo']>restore['active_hi_ns']:
            result['received_after_reopening']+=1
            result['delayed_sequences'].append(seq)
            result['sent_echo_after_reopening']+=int('responded' in row)
            result['reply_after_reopening']+=int('reply' in row)
        else:result['uncertain_receipt_boundary']+=1
    return result

def extra(n,d,x,p,data):
    cap=d/'reassembled/capture'
    get=lambda k:read(cap/(k+'.json'))
    cf=get('settings')
    inv=get('inventory')
    count=runtime(n,cf,inv,p,get)
    suf=suffix(n)
    for k,name in [('np','trustgap-quarantine-target'),('cnp','trg31-deny-target')]:
        need(get(k)['metadata']['name']==name+suf,'policy name')
    epochs=[]
    for kind in ('initial','restored','final'):
        frame=data['signed_transitions'][kind]
        if frame is None:
            epochs=[]
            break
        event,=[z for z in x.signed_events if z['seq']==frame['seq']]
        need(event['generation']==frame['generation'] and event['boot_id']==inv['boots'][0] and
            event['allow']==(kind=='restored') and event['updated'] and not event['expired'] and
            not event['pending'],'activation')
        epochs.append(event)
    need(all(u['active_hi_ns']<v['active_lo_ns'] and u['generation']<v['generation']
             for u,v in zip(epochs,epochs[1:])),'activation order')
    flows={}
    for s,t in x.v.PAIRS:
        for mode in x.v.MODES:
            key='_'.join((s,t,mode))
            flows[key]=late(x.probe_logs,s,t,mode,epochs)
    need(len(x.traces)==8*216*4 and len(flows)==8,'streams')
    need(all(z["data"]["boot"]==inv["boots"][0] for z in (x.probe_logs[r][0] for r in x.v.ROLES)),'boot')
    return dict(runtime_identities=count,app_digest=b.DIGEST,application_operation="NOT_INSTRUMENTED",
                received_and_echoes=flows,activation_triplet=len(epochs)==3,checks=len(x.traces))

def verify(d,copies,prefix):
    loader=b.loader()
    n=loader.number(d)
    need(len(prefix)==len(copies)==2 and d.name==tag(n)+'-run' and not d.is_symlink(),'paths')
    result=rendered(n,loader).verify(d,copies,prefix)
    need(result['attempt']=='C'+str(n) and result['selected_worker']==n-14 and result['verified_archive']
         and result['journal']['initial_generation']==0 and result['journal']['revoked']==2,'identity')
    result['prefix_sha256']=prefix[0]
    return result

if __name__=='__main__':
    cli=argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('directory',type=Path)
    for k in ('copies','prefix'):cli.add_argument('--'+k,nargs=2,required=True)
    opt=cli.parse_args()
    print(json.dumps(verify(opt.directory,opt.copies,opt.prefix),sort_keys=True,allow_nan=False))
