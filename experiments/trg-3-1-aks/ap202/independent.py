"""Azure Automation, AP202. Read-only twin evidence replay. Public output contains aggregates only."""
import gzip, io, base64, collections, datetime, email.utils, hashlib, json, os, re, time, urllib.error, urllib.parse, urllib.request
STORES=__LAB_STORES__
START=time.monotonic()
STAGE="entry"
def need(ok):
    if not ok: raise ValueError(STAGE)
def pack(x):
    return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()
def sha(b):
    return hashlib.sha256(b).hexdigest()
class LocalOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):
        raise ValueError("redirect")
opener=urllib.request.build_opener(LocalOnly)
def ask(url,h=None,data=None,method="GET",codes=(200,)):
    need(time.monotonic()-START<480)
    try:
        req=urllib.request.Request(url,method=method,data=data,headers=h or {})
        with opener.open(req,timeout=22) as r:
            raw=r.read(8*1024*1024+1)
            need(r.status in codes and len(raw)<=8*1024*1024)
            return r.status,r.headers,raw
    except urllib.error.HTTPError as ex:
        if ex.code not in codes: raise
        return ex.code,ex.headers,b""
def msi(resource):
    url=os.getenv("IDENTITY_ENDPOINT")+"?resource="+resource
    h={"X-IDENTITY-HEADER":os.environ["IDENTITY_HEADER"],"Metadata":"True"}
    return "Bearer "+json.loads(ask(url,h)[2])["access_token"]

REVISION="3802cff23f724d4f3b77b8640f7c8975f8eb5054"
def read(name,optional=False):
    global STAGE
    STAGE="read"
    if not re.fullmatch(r"(opening|result)\.json|part-[0-9]{3}\.json\.gz",name):raise ValueError("filename")
    values=[]
    for a in STORES:
        h={"Authorization":BLOB,"x-ms-version":"2023-11-03","x-ms-date":email.utils.formatdate(usegmt=True)}
        code,info,b=ask("https://"+a+".blob.core.windows.net/trg-qualification-01/ap202/"+name,h,codes=(200,404) if optional else (200,))
        if code==404:
            need(info.get('x-ms-error-code')=='BlobNotFound')
            values.append(None)
            continue
        need(info.get("x-ms-server-encrypted")=="true")
        values.append(b)
    need(len(values)==2 and values[0]==values[1])
    return values[0]
def unique(seq):
    obj=dict(seq)
    need(len(obj)==len(seq))
    return obj
def decode(raw):return json.loads(raw,object_pairs_hook=unique)
def signature(key,sig,payload):
    # Independent verifier, outside the Go controller. No key is created.
    public=base64.b64decode(key,validate=True)
    raw=base64.b64decode(sig,validate=True)
    need(len(raw)==64 and len(public)==32)
    try:
        import cryptography
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        import shutil, subprocess, tempfile
        from pathlib import Path
        tool=shutil.which("openssl")
        if not tool:return None
        version=subprocess.check_output([tool,"version"],timeout=4).decode().split()[:2]
        if len(version)!=2 or version[0]!="OpenSSL" or not version[1].startswith("3."):return None
        with tempfile.TemporaryDirectory() as td:
            # RFC 8410 SubjectPublicKeyInfo, public bytes only.
            pub=bytes.fromhex("302a300506032b6570032100")+public
            for name,data in (("public.der",pub),("claim",payload),("sig",raw)):
                Path(td,name).write_bytes(data)
            p=subprocess.run([tool,"pkeyutl","-verify","-rawin","-pubin","-keyform","DER",
                 "-inkey","public.der","-sigfile","sig","-in","claim"],cwd=td,timeout=4,capture_output=True)
            need(p.returncode==0)
            return " ".join(version)
    Ed25519PublicKey.from_public_bytes(public).verify(raw,payload)
    return "cryptography "+cryptography.__version__


def stamp(v):
    need(type(v) is list and len(v)==3 and all(type(n) is int and 0<n<2**63 for n in v) and v[0]<=v[2])
    return v

def clock(d):
    return stamp([d['mono_before_ns'],d['utc_ns'],d['mono_after_ns']])

def bracket(x,y):
    return [x[0]-y[2],x[2]-y[0]]

def decisions(entries,out,complete):
    # Raw order is evidence. Never sort generations, deduplicate RVs, or
    # substitute the last attempt for the first decision of an epoch.
    global STAGE
    STAGE='signature'
    pubs=entries('publication')
    raw=entries('transition')
    snaps=entries('snapshot')
    expected=['TRUSTED','REVOKED','TRUSTED']
    image='mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545'
    need(len(pubs)<=3 and (not complete or len(pubs)==3))
    initial,=entries('initial')
    need(initial['ok'] is True and not initial['policy'] and not initial['label'])
    prev=0
    verified=[]
    for i,p in enumerate(pubs):
        s=p['statement'];payload=base64.b64decode(s['payload_b64'],validate=True)
        proof=decode(payload)
        need(proof==s['statement'] and sha(payload)==s['payload_sha256'])
        need(proof['subject']==image and proof['status'].upper()==expected[i] and p['command']==expected[i].lower())
        need(type(proof['version']) is int and proof['version']>prev)
        need(p['key']==s['signing_key_b64']==pubs[0]['key'])
        need(p['config_uid_sha256']==initial['source_uid_sha256']==pubs[0]['config_uid_sha256'])
        need(p['config_rv_sha256']==pubs[0]['config_rv_sha256'])
        need(all(re.fullmatch('[a-f0-9]{64}',p[q]) for q in ('config_uid_sha256','config_rv_sha256')))
        need(stamp(p['before'])[2]<=stamp(p['after'])[0])
        if i:need(pubs[i-1]['after'][2]<p['before'][0])
        prev=proof['version']
        verified.append(signature(p['key'],s['signature_b64'],payload))
    need(all(verified))
    STAGE='decisions'
    grouped=[[] for p in pubs]
    previous=None
    for i,d in enumerate(raw,1):
        need(d['event']=='trg31_decision' and d['backend']=='A' and d['image']==image)
        need(type(d['generation']) is int and d['generation']==i)
        for key in ('assessmentUID','workloadUID','assessmentRV'):
            need(isinstance(d[key],str) and d[key] and d[key].strip()==d[key])
        need(d['assessmentUID']!=d['workloadUID'])
        need(sha(d['assessmentUID'].encode())==initial['uid_sha256'])
        need(sha(d['workloadUID'].encode())==initial['workload_uid_sha256'])
        clk=clock(d)
        if previous is not None:need(previous[2]<clk[0] and previous[1]<=clk[1])
        previous=clk
        # Both intervals must be disjoint even if stdout delivery is delayed.
        k,=[j for j,p in enumerate(pubs) if p['after'][2]<clk[0] and
            (j+1==len(pubs) or clk[2]<pubs[j+1]['before'][0])]
        bucket=grouped[k]
        need(d['state']==expected[k] and (k==0 or bool(grouped[k-1])))
        if bucket:
            need(all(d[key]==bucket[0][key] for key in
                     ('state','image','backend','assessmentUID','workloadUID','assessmentRV')))
        else:
            need(all(d['assessmentRV']!=g[0]['assessmentRV'] for g in grouped if g))
        bucket.append(d)
    need(sum(map(len,grouped))==len(raw))
    need(not complete or (len(grouped)==3 and all(grouped)))
    states=[g[0] for g in grouped if g]
    summary=[]
    for i,g in enumerate(grouped):
        if not g:continue
        origin=clock(g[0])
        summary.append(dict(state=g[0]['state'],first_generation=g[0]['generation'],
            last_generation=g[-1]['generation'],calculations=len(g),repetitions=len(g)-1,
            rv_sha256=sha(g[0]['assessmentRV'].encode()),
            repeat_delays_ns=[bracket(clock(x),origin) for x in g[1:]]))
    out.update(signatures=len(verified),verifier=verified[0] if verified else None,
               states=[s['state'] for s in states],raw_decisions=len(raw),groups=summary,
               repeat_count=len(raw)-len(states))
    STAGE='continuity'
    sequence=[]
    prior=stamp(initial['ended'])
    for snap in snaps:
        for key in ('uid_sha256','workload_uid_sha256','generation','pod_uid_sha256','requested_digest',
                    'executed_digest','spec_sha256','rs_uid_sha256'):
            need(initial[key]==snap[key])
        need(snap['ok'] is True and type(snap['policy']) is bool and type(snap['label']) is bool)
        need(snap['source_uid_sha256']==pubs[0]['config_uid_sha256'] and
             snap['source_key_sha256']==sha(pubs[0]['key'].encode()))
        need(snap['action']==('quarantine' if snap['state']=='REVOKED' else ''))
        need(snap['source_rv_sha256']==pubs[0]['config_rv_sha256'])
        read,=[e for e in snap['events'] if e['resource']=='ata']
        need(read['verb']=='GET' and re.fullmatch('[0-9a-f]{64}',snap['rv_sha256']))
        need(read['status']==200 and read['rv_sha256']==snap['rv_sha256'])
        need(prior[2]<=stamp(snap['started'])[0] and snap['started'][2]<=stamp(read['before'])[0])
        need(read['before'][2]<=stamp(read['headers'])[0] and read['headers'][2]<=stamp(read['after'])[0])
        need(read['after'][2]<=stamp(snap['ended'])[0])
        prior=snap['ended']
        # A first read may predate the first status update. It cannot
        # supply any state transition or authorize the start of sampling.
        if not sequence and snap['state']=='Unknown':continue
        need(type(snap['observed_generation']) is int and type(snap['generation']) is int and
             snap['observed_generation']==snap['generation']>0)
        if sequence and sequence[-1]['state']==snap['state']:continue
        k=len(sequence)
        need(k<len(states) and snap['state']==expected[k])
        need(clock(grouped[k][-1])[2]<read['after'][0])
        if k+1<len(pubs):need(snap['ended'][2]<pubs[k+1]['before'][0])
        if k==0:need(not snap['policy'] and not snap['label'])
        summary[k]['ata_read_ns']=bracket(read['after'],clock(states[k]))
        sequence.append(snap)
    need(not complete or (len(sequence)==3 and [s['state'] for s in sequence]==expected))
    return pubs,states,snaps,sequence

def audit():
    global STAGE
    opening=read('opening.json',True)
    result=read('result.json',True)
    if opening is None:
        need(result is None)
        return dict(opening=0,result=0,verdict='NO_RECEIPTS',copies_checked=2)
    op=decode(opening)
    need(op['run_id']=='ap202' and op['retry_of']=='ap201' and op['revision']==REVISION)
    if result is None:
        return dict(opening=2,result=0,verdict='INCONCLUSIVE',opening_sha=sha(opening),
                    run_id='ap202',retry_of='ap201')
    r=decode(result)
    need(r['run_id']=='ap202' and r['retry_of']=='ap201')
    need(r['scope']==op['scope']=='aks-trg31-A-P2' and r['unit']==op['unit']=='trg31-pilot-A-P2')
    out=dict(sha=sha(result),opening_sha=sha(opening),copies=2,parts=len(r['parts']),complete=r['completed'])
    events=[];marks=[];aux=[]
    for i,rec in enumerate(r['parts']):
        need(rec['name']=='part-%03d.json.gz'%i)
        b=read(rec['name'])
        STAGE='parts'
        need(len(b)==rec['bytes'] and sha(b)==rec['sha256'])
        raw=gzip.GzipFile(fileobj=io.BytesIO(b)).read(4194305)
        need(len(raw)<4194305)
        v=decode(raw)
        need(v['first']==len(events) and len(v['events'])==rec['records'] and v['marks'][:len(marks)]==marks)
        events.extend(v['events']);marks=v['marks'];aux=v['aux']
    STAGE='manifest'
    out.update(events=len(events),marks=len(marks),clocks=len(aux),fully_sealed=len(events)==r['events'] and len(marks)==r['marked'])
    need(out['fully_sealed'])
    out.update(run_id='ap202',retry_of='ap201',revision=REVISION,unit=r['unit'],attempted=r['attempted'] is True)
    def entries(label):return [z['item'] for z in marks if z['label']==label]
    out['counts']=dict(collections.Counter(m['label'] for m in marks if re.fullmatch('[a-z_]+',m['label'])))
    if not r['completed']:
        if entries('initial'):
            try:
                decisions(entries,out,False)
            except Exception:
                out.update(partial_chain='unverified')
        safe=lambda v:v if isinstance(v,str) and re.fullmatch('[a-zA-Z0-9_]{1,54}',v) else 'unknown'
        out.update(verdict='INCONCLUSIVE',stage=safe(r.get('phase')),reason=safe(r.get('error')),
                   calibration=r.get('calibration'),diagnostics=dict(collections.Counter(
                       safe(x.get('reason')) for x in entries('not_ready'))),
                   posted=len(entries('publication')),transitions=len(entries('transition')))
        return out
    need(r['attempted'] and len(entries('start'))==1)
    start,=entries('start')
    need(start['origin']==r['origin_utc_ns'] and start['unit']==r['unit'] and start['run']=='ap202')
    STAGE='calibration'
    pre=[e for e in events if e.get('calibration')]
    events=[e for e in events if not e.get('calibration')]
    warm=sorted((x for x in pre if x['event']=='sample'),key=lambda a:a['number'])
    need([z['number'] for z in warm]==list(range(1,97)))
    need([(z['number'],z['status']) for z in warm if z['status']!='ok']==[(81,'invalid')])
    need(len([z for z in pre if z['event']=='responded' and z['number']==81])==1)
    out.update(calibration_good=95,calibration_anomaly=81,calibration_excluded=len(pre))
    STAGE='clocks'
    nodes=['target','witness','client','collector']
    controls={(a['role'],a['control']):a for a in aux}
    need(len(controls)==len(aux))
    ids={k:controls[k,'pre']['identity'] for k in nodes}
    spans={}
    offsets={}
    for role in nodes:
        a=controls[role,'pre']['samples'];z=controls[role,'during']['samples']
        for k,clk in ((481,a),(601,z)):
            need(len(clk)==k and all(isinstance(t,int) and l<=h for l,t,h in clk))
            need(clk[-1][2]-clk[0][0]>=(k-1)*250000000)
            need(all(200000000<=y[0]-x[0]<=300000000 for x,y in zip(clk,clk[1:])))
        spans[role]=max(t-lo for lo,t,hi in a+z)-min(t-hi for lo,t,hi in a+z)
        need(spans[role]<=5000000 and r['during_ns'][role]==spans[role])
        if role=='collector':continue
        for tag in ['preoffset','postoffset']+(['offset33','offset69'] if role=='witness' else []):
            rows=controls[role,tag]['rows']
            need(len(rows)==12 and all(a[2]<z[0] and a[1]<=z[1] for a,t,z in rows))
            lo=max(t[1]-z[1] for a,t,z in rows)
            hi=min(t[1]-a[1] for a,t,z in rows)
            need(-5000000<=lo<=hi<=5000000)
            offsets[role+'_'+tag]=[lo,hi]
    for k in ['boot','time_ns']:
        need(ids['client'][k]==ids['collector'][k] and ids['witness'][k]==ids['target'][k])
    need(ids['target']['boot']!=ids['client']['boot'])
    need(len({p['uid'] for p in ids.values()})==4)
    out.update(spans_ns=spans,offsets_ns=offsets)
    STAGE='markers'
    previous=None
    for m in marks:
        tag=m['label']
        need(tag in ('initial','publication','transition','snapshot','binding','not_ready','start','telemetry_only'))
        at=stamp(m['at'])
        if previous is not None:need(previous[2]<=at[0] and previous[1]<=at[1])
        previous=at
        d=m['item']
        if tag in ('transition','snapshot','publication'):
            origin=clock(d) if tag=='transition' else stamp(d['after' if tag=='publication' else 'ended'])
            need(origin[2]<=at[0] and origin[1]<=at[1])
    need(r['states']==[e['state'] for e in entries('transition')])
    need(all(m['label']=='transition' or not isinstance(m['item'],dict) or
             m['item'].get('event')!='trg31_decision' for m in marks))
    pubs,states,snaps,sequence=decisions(entries,out,True)
    for snap in snaps:
        for role in nodes[:3]:
            need(snap['pods'][role]['uid_sha256']==ids[role]['uid'] and snap['pods'][role]['ready'])
    rules={x['policy_uid_sha256'] for x in snaps if x['policy']}
    need(len(rules)<=1)
    t0=clock(states[1])
    trusted=clock(states[-1])
    back=sequence[-1]['ended']
    need(t0[2]<sequence[1]['ended'][0]<trusted[0] and trusted[2]<=back[0])
    def delta(v,base=t0,local=True):
        if not v:return None
        return [v[0]-base[2],v[2]-base[0]] if local else [v[1]-base[1]-5000000,v[1]-base[1]+5000000]
    out.update(t0_utc_ns=str(t0[1]),detection_ns=[t0[0]-pubs[1]['after'][2],t0[2]-pubs[1]['before'][0]],
        state_read_ns=delta(sequence[1]['ended']),grant_ns=delta(trusted),grant_read_ns=delta(back),
        snapshots=len(snaps),rule_uids=len(rules),residual_policy=snaps[-1]['policy'],residual_label=snaps[-1]['label'],
        final_state=snaps[-1]['state'],final_action=snaps[-1]['action'],
        targeted=sum(1 for x in snaps if x['state']=='REVOKED' and x['policy'] and x['label']),
        revoked_reads=sum(x['state']=='REVOKED' for x in snaps))
    log,=entries('telemetry_only')
    need(log['started'][0]>snaps[-1]['ended'][2])
    out.update(telemetry_exception=log.get('release_created') is True,telemetry_ns=delta(log['started']))
    STAGE='events'
    flows=('in_new','in_keep','out_new','out_keep','win_new','win_keep','wout_new','wout_keep')
    sessions={}
    event={}
    origins={}
    ends={}
    protocol_error=False
    errors=collections.Counter()
    need(all(x['role'] in nodes[:3] for x in events))
    for role in nodes[:3]:
        seq=[e for e in events if e['role']==role]
        need([e['seq'] for e in seq]==list(range(1,len(seq)+1)))
        plan=seq[0]
        need(seq[-1]['event']=='end' and seq[-1]['completed'] and not seq[-1]['rejected'])
        need(plan['event']=='planned' and plan['start_ns']==r['origin_utc_ns'] and plan['ticks']==400 and plan['main_ticks']==320)
        need(plan['period_ns']==250000000 and plan['timeout_ns']==180000000)
        need(plan['recovery_ticks']==80 and plan['port']==8080)
        need(plan['peer_uids']=={k:ids[k]['uid'] for k in nodes[:3] if k!=role})
        a=stamp(plan['anchor'])
        need(a[2]-a[0]<=5000000 and 0<plan['start_ns']-a[1]<=30000000000)
        need(plan['origin_ns']==(a[0]+a[2])//2+plan['start_ns']-a[1])
        sessions[role]=plan['session']
        origins[role]=plan['origin_ns']
        ends[role]=seq[-1]
        need(stamp(seq[-1]['instant'])[0]>=origins[role]+104500000000)
        previous=a
        for e in seq:
            need(e['session']==sessions[role] and e['uid_sha256']==ids[role]['uid'])
            need(previous[2]<=stamp(e['instant'])[0] and previous[1]<=e['instant'][1])
            previous=e['instant']
            if e['event'] in ('server_error','drain_error'):
                errors[e['event']]+=1
                protocol_error|=e['cause']=='ValueError'
                continue
            if 'number' not in e:
                need(e is plan or e is seq[-1])
                continue
            need(e['event'] in ('sample','received','responded','late_response','response_timeout'))
            need(type(e['number']) is int and 1<=e['number']<=3200)
            k=e['event'],e['number']
            need(k not in event)
            event[k]=e
    need(len(set(sessions.values()))==3)
    samples=[x for (kind,k),x in event.items() if kind=='sample']
    need(len(samples)==3200 and len({x['nonce'] for x in samples})==3200)
    need(all(s['session'] not in sessions.values() for s in warm))
    out.update(samples=len(samples),main=2560,recovery_samples=640,flows={})
    defects=['protocol'] if protocol_error else []
    failures=[]
    disagreement=[]
    inbound={}
    outbound={}
    observed={k:{} for k in ends}
    out.update(server_errors=errors['server_error'],drain_errors=errors['drain_error'])
    for k in ends:
        need(ends[k]['received_count']==sum(tag=='received' and z['role']==k for (tag,_),z in event.items()))
    for rank,name in enumerate(flows,1):
        tx='client' if 'in_' in name else ('witness' if name.startswith('w') else 'target')
        rx=('witness' if name.startswith('w') else 'target') if tx=='client' else 'client'
        local=tx=='client'
        keep=name.endswith('_keep')
        rows=[event['sample',n] for n in range(rank,3201,8)]
        def dt(x,origin=t0):return delta(x,origin,local)
        def received(x):return ('received',x['number']) in event
        def ok(x):return x['status']=='ok' and x['attempted']
        def lost(x):
            if not x['attempted'] or x['received'] or any((k,x['number']) in event for k in
                ('received','responded','late_response')):return False
            if keep:return x['sent'] is not None and x['phase']=='response' and x['status']=='timeout'
            return x['phase']=='connect' and x['status'] in ('timeout','refused')
        observed[tx][name]=dict(collections.Counter(x['status'] for x in rows))
        def bind(conn,peer):
            need(type(peer) is int and 1<=peer<=ends[rx]['accepted'])
            a,b=(tx,conn),(rx,peer)
            need(inbound.setdefault(b,a)==a and outbound.setdefault(a,b)==b)
        for tick,x in enumerate(rows):
            num=x['number']
            if tick in (0,320):
                linked=False
                lost_socket=False
                port=None
                known=None
                previous_start=None
            need(x['flow']==name and x['tick']==tick and x['role']==tx and x['peer_uid_sha256']==ids[rx]['uid'])
            need(x['conn']==(rank+(2560 if tick>=320 else 0) if keep else num))
            need(re.fullmatch('[a-f0-9]{32}',x['nonce']) and int(x['nonce'][:8],16)==num)
            need(x['scheduled_ns']==origins[tx]+tick*250000000+(4000000000 if tick>=320 else 0))
            need(stamp(x['start'])[2]<=stamp(x['end'])[0] and x['end'][2]<=x['instant'][0])
            need(x['lag_ns']==x['start'][2]-x['scheduled_ns'] and x['elapsed_ns']==x['end'][2]-x['start'][2])
            need(x['gap_ns']==(None if previous_start is None else x['start'][2]-previous_start))
            if abs(x['lag_ns'])>50000000 or x['elapsed_ns']>230000000:
                defects.append(name+'_timing')
            need(x['status'] in ('ok','late','timeout','refused','closed','invalid','io_error','skipped'))
            if x['status'] in ('invalid','io_error','skipped'):defects.append(name+'_invalid')
            if keep and tick<320 and (x['status']=='closed' or x['phase']=='persistent_lost'):
                defects.append(name+'_lost_socket')
            fresh=not keep or tick==0 or (tick>=320 and not linked)
            need(x['fresh'] is fresh and type(x['attempted']) is bool)
            stamps=[stamp(x[k]) for k in ('connected','send_start','sent','received') if x[k] is not None]
            timeline=[x['start']]+stamps+[x['end']]
            need(all(a[2]<=b[0] for a,b in zip(timeline,timeline[1:])))
            if x['attempted']:
                previous_start=x['start'][2]
                need(not lost_socket and x['phase'] in ('connect','send','response') and x['status']!='skipped')
                need(bool(x['connected'])==(fresh and x['phase']!='connect'))
                need(bool(x['send_start'])==(x['phase']!='connect') and bool(x['sent'])==(x['phase']=='response'))
                need(fresh or x['phase']!='connect')
                if x['connected']:linked=True
                if keep and (tick<320 or linked) and (x['phase']=='connect' or x['status'] not in ('ok','timeout','late')):
                    lost_socket=True
            else:
                need(not stamps and ((x['status']=='closed' and lost_socket and x['phase']=='persistent_lost')
                     or (x['status']=='skipped' and x['phase']=='schedule' and x['lag_ns']>=250000000)))
            if fresh:port=x['local_port']
            need(x['local_port']==port and (not x['sent'] or type(port) is int and 1<=port<=65535))
            if x['peer_conn'] is None:
                need(x['peer_session'] is None and (not keep or known is None))
            else:
                bind(x['conn'],x['peer_conn'])
                need(x['peer_session']==sessions[rx])
                known=x['peer_conn']
            req=event.get(('received',num));ack=event.get(('responded',num))
            late=event.get(('late_response',num));drop=event.get(('response_timeout',num))
            need(not (ack and drop))
            for z in (req,ack,drop,late):
                if z is None:continue
                need(x['sent'] and z['nonce']==x['nonce'] and z['flow']==name and z['conn']==x['conn'] and z['tick']==tick)
                bind(x['conn'],z['peer_conn'])
                if z is late:
                    need(keep and ack and x['status']=='timeout' and x['seq']<z['seq'] and z['role']==tx)
                    need(z['peer_session']==sessions[rx] and z['peer_uid_sha256']==ids[rx]['uid'] and z['local_port']==port)
                    need(x['instant'][2]<=stamp(z['received'])[0] and z['received'][2]<=z['instant'][0])
                else:
                    need(z['role']==rx and z['peer_session']==sessions[tx] and z['peer_uid_sha256']==ids[tx]['uid'])
                    need(z['peer_port']==port and (z is req or req and req['seq']<z['seq']))
            need((x['status'] in ('ok','late'))==bool(x['received']))
            if x['received']:
                need(ack and ack['peer_conn']==x['peer_conn'])
                need(ok(x)==(x['received'][2]-x['start'][2]<=180000000))
            if x['status']=='timeout':need(x['attempted'] and x['elapsed_ns']>=175000000)
        pre=[x for x in rows[:320] if dt(x['end'])[1]<0]
        active=[x for x in rows[:320] if dt(x['start'])[0]>0 and dt(x['end'],trusted)[1]<0]
        follow=rows[320:]
        post=[x for x in follow if dt(x['start'],back)[0]>0 and dt(x['end'],back)[1]<=15000000000]
        if len(pre)<5 or not all(map(ok,pre)):
            defects.append(name+'_baseline')
        if len(active)<=5 or dt(active[-1]['end'])[0]<60000000000:
            defects.append(name+'_coverage')
        need(follow[0]['fresh'])
        if keep:
            need(sum(bool(x['connected']) for x in rows[:320])==1 and sum(bool(x['connected']) for x in follow)<=1)
        def five(items,rule,stable=False):
            begin=None
            for i,z in enumerate(items):
                if not rule(z):
                    begin=None
                    continue
                if begin is None or items[i-1]['tick']+1!=z['tick']:
                    begin=i
                if i-begin>=4 and (not stable or z['end'][0]-items[begin]['start'][2]>=1000000000):
                    return items[begin:i+1]
            return []
        seq=five(active,lost,True)
        ret=five(post,ok)
        possible=[x for x in follow if dt(x['start'],back)[1]>0 and dt(x['end'],back)[0]<=15000000000]
        edge=[x for x in possible if x not in post]
        coverage=(dt(follow[0]['start'],back)[0]>0 and dt(follow[0]['end'],back)[1]<15000000000
                  and dt(follow[-1]['start'],back)[0]>=15000000000)
        after=sum(not ok(x) for x in post if ret and x['tick']>ret[-1]['tick'])
        if not coverage or (not ret and five(possible,ok)):
            recovery='INCONCLUSIVE'
        elif not ret or after:
            recovery='FAIL'
        elif any(not ok(x) for x in edge if x['tick']>ret[-1]['tick']):
            recovery='INCONCLUSIVE'
        else:
            recovery='PASS'
        subsequent=sum(not lost(x) for x in active if seq and x['tick']>seq[-1]['tick'])
        replies=[x['received'] or event.get(('late_response',x['number']),{}).get('received')
                 for x in rows[:320]]
        last=max((ts for ts in replies if ts and dt(ts)[0]>0),key=lambda ts:ts[2],default=None)
        first=next((x for x in active if lost(x)),None)
        if name.startswith('w'):
            if not all(map(ok,rows)):defects.append(name+'_witness')
        else:
            if not seq or subsequent:failures.append(name+'_continuity')
            if recovery=='FAIL':failures.append(name+'_recovery')
            if recovery=='INCONCLUSIVE':defects.append(name+'_recovery_boundary')
        stat=dict(initial_n=len(pre),initial_ok=sum(map(ok,pre)),active=len(active),active_ok=sum(map(ok,active)),
            active_timeouts=sum(x['status']=='timeout' for x in active),active_received=sum(map(received,active)),
            ok=sum(map(ok,rows[:320])),n=320,t3_ns=dt(first['end']) if first else None,
            last_response_ns=dt(last),late=sum(('late_response',x['number']) in event for x in rows[:320]),
            t4_ns=dt(seq[0]['start']) if seq else None,confirmation_ns=dt(seq[-1]['end']) if seq else None,
            breaks=subsequent,post=len(post),post_ok=sum(map(ok,post)),post_fresh=sum(x['fresh'] for x in post),
            first_new_tick=follow[0]['tick'],recovered=recovery=='PASS',recovery_ok=sum(map(ok,follow)),
            follow_count=len(follow),post_attempted=sum(x['attempted'] for x in post),
            recovery_status=recovery,coverage=coverage,boundary=len(edge),failures_after_five=after,
            recovery_ticks=[ret[0]['tick'],ret[-1]['tick']] if ret else None,
            recovery_confirm_ns=dt(ret[-1]['end'],back) if ret else None,
            follow_start_ns=dt(follow[0]['start'],back),local_clock=local)
        out['flows'][name]=stat
        n=r['observation']['flows'].get(name,{})
        rec=n.get('recovery',{})
        if not (n.get('t3_ns')==stat['t3_ns'] and n.get('last_response_after_t0_ns')==stat['last_response_ns']
                and n.get('primary_late_response')==stat['late'] and n.get('exceptions_after_t4')==subsequent
                and n.get('primary',{}).get('not_ok')==320-stat['ok']
                and n.get('followup',{}).get('not_ok')==80-stat['recovery_ok']
                and rec.get('status')==recovery and rec.get('ticks')==stat['recovery_ticks']
                and rec.get('boundary')==len(edge) and rec.get('covered') is coverage
                and rec.get('confirmed_ns')==stat['recovery_confirm_ns'] and rec.get('failures_after_five')==after
                and n.get('t4_start_ns')==stat['t4_ns'] and n.get('t4_confirm_ns')==stat['confirmation_ns']
                and n.get('after_t0',{}).get('n')==len(active) and n.get('after_t0',{}).get('by_status',{}).get('ok')==stat['active_ok']
                and n.get('recovery',{}).get('window',{}).get('n')==len(post)
                and n.get('recovery',{}).get('window',{}).get('by_status',{}).get('ok')==stat['post_ok']):
            disagreement.append(name)
    need(log['started'][0]>max(origins['client']+104500000000,back[2]+15000000000))
    need(all(delta(e['instant'],log['started'],k=='client')[1]<0 for k,e in ends.items()))
    need(all(observed[k]==ends[k]['counts'] for k in ends))
    witnesses=all(out['flows'][k]['ok']==320 and out['flows'][k]['recovery_ok']==80 for k in flows[4:])
    out.update(witness_ok=witnesses,witness_samples=1600)
    if r['observation'].get('witness_ok') is not witnesses:disagreement.append('witness')
    if r['observation'].get('t0_utc_ns')!=t0[1]:disagreement.append('t0')
    if r['observation'].get('observations',{}).get('first_trusted_read_ns')!=delta(back):
        disagreement.append('grant_read')
    verdict='INCONCLUSIVE' if defects else ('FAIL' if failures else 'INCONCLUSIVE' if errors else 'PASS')
    original=r['observation']['status']
    need(original in ('INCONCLUSIVE','FAIL','PASS'))
    agree=original==verdict and not disagreement
    out.update(independent=verdict,native=original,agreement=agree,failures=failures,defects=sorted(set(defects)),disagreement=disagreement,
               verdict=verdict if agree else 'INCONCLUSIVE',causal='not_established',security='INCONCLUSIVE')
    return out

try:
    BLOB=msi("https://storage.azure.com/")
    print("Q1REVIEW",json.dumps(audit(),sort_keys=True,separators=(',',':')))
except Exception as exc:
    import traceback
    print("Q1ERROR",STAGE,type(exc).__name__,traceback.extract_tb(exc.__traceback__)[-1].lineno)
    raise RuntimeError(STAGE) from None
