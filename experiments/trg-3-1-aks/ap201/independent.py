"""Azure Automation, AP201. Read-only twin evidence replay. Public output contains aggregates only."""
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

REVISION="b5d99334796d85eeaee0d12833d51c1b1bf95361"
def read(name,optional=False):
    global STAGE
    STAGE="read"
    if not re.fullmatch(r"(opening|result)\.json|part-[0-9]{3}\.json\.gz",name):raise ValueError("filename")
    values=[]
    for a in STORES:
        h={"Authorization":BLOB,"x-ms-version":"2023-11-03","x-ms-date":email.utils.formatdate(usegmt=True)}
        code,info,b=ask("https://"+a+".blob.core.windows.net/trg-qualification-01/ap201/"+name,h,codes=(200,404) if optional else (200,))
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

def audit():
    global STAGE
    opening=read('opening.json',True)
    result=read('result.json',True)
    if opening is None:
        need(result is None)
        return dict(opening=0,result=0,verdict='NO_RECEIPTS',copies_checked=2)
    if result is None:
        return dict(opening=2,result=0,verdict='INCONCLUSIVE',opening_sha=sha(opening))
    r=decode(result)
    need(r['run_id']=='ap201' and 'retry_of' not in r)
    need(decode(opening)['run_id']=='ap201' and 'retry_of' not in decode(opening))
    need(decode(opening)['revision']==REVISION and r['scope']=='aks-trg31-A-P2' and r['unit']==decode(opening)['unit']=='trg31-pilot-A-P2')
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
    out.update(run_id='ap201',revision=REVISION,unit=r['unit'],attempted=r['attempted'] is True)
    def entries(label):return [z['item'] for z in marks if z['label']==label]
    out['counts']=dict(collections.Counter(m['label'] for m in marks if re.fullmatch('[a-z_]+',m['label'])))
    if not r['completed']:
        safe=lambda v:v if isinstance(v,str) and re.fullmatch('[a-zA-Z0-9_]{1,54}',v) else 'unknown'
        out.update(verdict='INCONCLUSIVE',stage=safe(r.get('phase')),reason=safe(r.get('error')),
                   calibration=r.get('calibration'),diagnostics=dict(collections.Counter(
                       safe(x.get('reason')) for x in entries('not_ready'))),
                   posted=len(entries('publication')),transitions=len(entries('transition')))
        return out
    need(r['attempted'] and len(entries('start'))==1)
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
    STAGE='signature'
    pubs=entries('publication');states=entries('transition');snaps=entries('snapshot')
    need([d['state'] for d in states]==['TRUSTED','REVOKED','TRUSTED'] and len(pubs)==3)
    initial,=entries('initial')
    need(not initial['policy'] and not initial['label'])
    prev=0
    verified=[]
    for i,(p,d) in enumerate(zip(pubs,states)):
        s=p['statement'];payload=base64.b64decode(s['payload_b64'],validate=True)
        proof=decode(payload)
        need(proof==s['statement'] and sha(payload)==s['payload_sha256'])
        need(proof['subject']==d['image']=='mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545')
        need(d['state']==proof['status'].upper()==p['command'].upper() and proof['version']>prev)
        need(p['key']==s['signing_key_b64']==pubs[0]['key'])
        need(d['event']=='trg31_decision' and d['backend']=='A' and d['generation']==i+1)
        need(sha(d['assessmentUID'].encode())==initial['uid_sha256'] and sha(d['workloadUID'].encode())==initial['workload_uid_sha256'])
        need(d['assessmentRV'] and p['before'][0]<=p['after'][2]<=d['mono_before_ns']<=d['mono_after_ns'])
        prev=proof['version']
        verified.append(signature(p['key'],s['signature_b64'],payload))
    need(all(verified))
    out.update(signatures=len(verified),verifier=verified[0],states=[s['state'] for s in states])
    STAGE='continuity'
    sequence=[]
    for snap in snaps:
        for key in ('uid_sha256','workload_uid_sha256','generation','pod_uid_sha256','requested_digest','executed_digest','spec_sha256','rs_uid_sha256'):
            need(initial[key]==snap[key])
        need(snap['ok'] and snap['observed_generation']==snap['generation'])
        need(snap['source_uid_sha256']==pubs[0]['config_uid_sha256'] and snap['source_key_sha256']==sha(pubs[0]['key'].encode()))
        need(snap['action']==('quarantine' if snap['state']=='REVOKED' else ''))
        for role in nodes[:3]:need(snap['pods'][role]['uid_sha256']==ids[role]['uid'] and snap['pods'][role]['ready'])
        if not sequence or sequence[-1]['state']!=snap['state']:sequence.append(snap)
    need([e['state'] for e in sequence]==out['states'])
    rules={x['policy_uid_sha256'] for x in snaps if x['policy']}
    need(len(rules)<=1)
    def clock(d):return [d['mono_before_ns'],d['utc_ns'],d['mono_after_ns']]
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
    for role in nodes[:3]:
        seq=[e for e in events if e['role']==role]
        need([e['seq'] for e in seq]==list(range(1,len(seq)+1)))
        plan=seq[0]
        need(seq[-1]['event']=='end' and seq[-1]['completed'] and not seq[-1]['rejected'])
        need(plan['event']=='planned' and plan['start_ns']==r['origin_utc_ns'] and plan['ticks']==400 and plan['main_ticks']==320)
        need(plan['period_ns']==250000000 and plan['timeout_ns']==180000000)
        sessions[role]=plan['session']
        origins[role]=plan['origin_ns']
        for e in seq:
            need(e['session']==sessions[role] and e['uid_sha256']==ids[role]['uid'])
            if 'number' not in e:continue
            k=e['event'],e['number']
            need(k not in event)
            event[k]=e
    need(len(set(sessions.values()))==3)
    samples=[x for (kind,k),x in event.items() if kind=='sample']
    need(len(samples)==3200 and len({x['nonce'] for x in samples})==3200)
    need(all(s['session'] not in sessions.values() for s in warm))
    out.update(samples=len(samples),main=2560,recovery_samples=640,flows={})
    defects=[]
    failures=[]
    disagreement=[]
    for rank,name in enumerate(flows,1):
        tx='client' if 'in_' in name else ('witness' if name.startswith('w') else 'target')
        rx=('witness' if name.startswith('w') else 'target') if tx=='client' else 'client'
        local=tx=='client'
        keep=name.endswith('_keep')
        rows=[event['sample',n] for n in range(rank,3201,8)]
        def dt(x,origin=t0):return delta(x,origin,local)
        def received(x):return ('received',x['number']) in event
        def ok(x):return x['status']=='ok'
        def lost(x):
            if received(x) or not x['attempted'] or x['received']:return False
            if keep:return x['sent'] is not None and x['phase']=='response' and x['status']=='timeout'
            return x['phase']=='connect' and x['status'] in ('timeout','refused')
        for tick,x in enumerate(rows):
            num=x['number']
            need(x['flow']==name and x['tick']==tick and x['role']==tx and x['peer_uid_sha256']==ids[rx]['uid'])
            need(x['scheduled_ns']==origins[tx]+tick*250000000+(4000000000 if tick>=320 else 0))
            if abs(x['start'][2]-x['scheduled_ns'])>50000000 or x['end'][2]-x['start'][2]>230000000:
                defects.append(name+'_timing')
            if x['status'] in ('invalid','io_error','skipped','closed'):defects.append(name+'_invalid')
            for kind in ('received','responded','late_response'):
                z=event.get((kind,num))
                if not z:continue
                need(z['role']==(tx if kind=='late_response' else rx) and z['nonce']==x['nonce'] and z['flow']==name and z['conn']==x['conn'])
                if kind!='late_response':need(z['peer_session']==sessions[tx] and z['peer_port']==x['local_port'])
            if ok(x):
                need(x['received'] and x['received'][2]-x['start'][2]<=180000000)
                need(received(x) and event['responded',num]['peer_conn']==x['peer_conn'])
            if x['status']=='timeout':need(x['end'][2]-x['start'][2]>=175000000)
        pre=[x for x in rows[:320] if dt(x['end'])[1]<0]
        active=[x for x in rows[:320] if dt(x['start'])[0]>0 and dt(x['end'],trusted)[1]<0]
        follow=rows[320:]
        post=[x for x in follow if dt(x['start'],back)[0]>0 and dt(x['end'],back)[1]<=15000000000]
        need(len(pre)>=5 and all(map(ok,pre[:5])) and len(active)>5 and dt(active[-1]['end'])[0]>=60000000000)
        need(follow[0]['fresh'] and dt(follow[0]['start'],back)[0]>0 and dt(rows[-1]['start'],back)[0]>=15000000000)
        if keep:
            need(len({x['conn'] for x in rows[:320]})==1 and rows[0]['conn']!=rows[320]['conn'])
            need(sum(bool(x['connected']) for x in rows[:320])==1 and sum(bool(x['connected']) for x in follow)<=1)
        def five(items,rule,stable=False):
            for i in range(len(items)-4):
                z=items[i:i+5]
                if z[-1]['tick']-z[0]['tick']==4 and all(rule(y) for y in z) and (not stable or z[-1]['end'][0]-z[0]['start'][2]>=1000000000):return z
            return []
        seq=five(active,lost,True)
        ret=five(post,ok)
        good=bool(ret) and all(ok(x) for x in post if x['tick']>ret[-1]['tick'])
        subsequent=sum(not lost(x) for x in active if seq and x['tick']>seq[-1]['tick'])
        replies=[x for x in rows[:320] if x['received'] and dt(x['received'])[0]>0]
        first=next((x for x in active if lost(x)),None)
        if not all(map(ok,pre)):defects.append(name+'_baseline')
        if name.startswith('w'):
            if not all(map(ok,rows)):failures.append(name+'_witness')
        else:
            if not seq or subsequent:failures.append(name+'_continuity')
            if not good:failures.append(name+'_recovery')
        stat=dict(initial_n=len(pre),initial_ok=sum(map(ok,pre)),active=len(active),active_ok=sum(map(ok,active)),
            active_timeouts=sum(x['status']=='timeout' for x in active),active_received=sum(map(received,active)),
            ok=sum(map(ok,rows[:320])),n=320,t3_ns=dt(first['end']) if first else None,
            last_response_ns=dt(replies[-1]['received']) if replies else None,late=sum(('late_response',x['number']) in event for x in rows),
            t4_ns=dt(seq[0]['start']) if seq else None,confirmation_ns=dt(seq[-1]['end']) if seq else None,
            breaks=subsequent,post=len(post),post_ok=sum(map(ok,post)),post_fresh=sum(x['fresh'] for x in post),
            first_new_tick=follow[0]['tick'],recovered=good,recovery_ok=sum(map(ok,follow)),
            follow_start_ns=dt(follow[0]['start'],back),local_clock=local)
        out['flows'][name]=stat
        n=r['observation']['flows'].get(name,{})
        if not (n.get('t4_start_ns')==stat['t4_ns'] and n.get('t4_confirm_ns')==stat['confirmation_ns']
                and n.get('after_t0',{}).get('n')==len(active) and n.get('after_t0',{}).get('by_status',{}).get('ok')==stat['active_ok']
                and n.get('recovery',{}).get('window',{}).get('n')==len(post)
                and n.get('recovery',{}).get('window',{}).get('by_status',{}).get('ok')==stat['post_ok']):
            disagreement.append(name)
    need(log['started'][0]>max(origins['client']+104500000000,back[2]+15000000000))
    verdict='INCONCLUSIVE' if defects else ('FAIL' if failures else 'PASS')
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
