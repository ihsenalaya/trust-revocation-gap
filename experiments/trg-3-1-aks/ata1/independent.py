"""Azure Automation, P2C01. Read-only twin evidence replay. Public output contains aggregates only."""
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

REVISION="40bdfae90296a13d3b589f6957e139257f6b3693"
def read(name,optional=False):
    global STAGE
    STAGE="read"
    if not re.fullmatch(r"(opening|result)\.json|part-[0-9]{3}\.json\.gz",name):raise ValueError("filename")
    values=[]
    for a in STORES:
        h={"Authorization":BLOB,"x-ms-version":"2023-11-03","x-ms-date":email.utils.formatdate(usegmt=True)}
        code,info,b=ask("https://"+a+".blob.core.windows.net/trg-qualification-01/p2c01/"+name,h,codes=(200,404) if optional else (200,))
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
    need(r['run_id']=='p2c01' and 'retry_of' not in r)
    need(decode(opening)['run_id']=='p2c01' and 'retry_of' not in decode(opening))
    need(decode(opening)['revision']==REVISION and r['scope']=='aks-p2c01-signed-tcp' and r['in_matrix'] is False)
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
    discovery=r.get('discovery',{})
    out["discovery"]={k:v for k,v in discovery.items() if re.fullmatch('[a-z_]{1,48}',k) and type(v) in (type(None),bool,int)}
    out["states"]=[x for x in r.get('decisions',[]) if x in ('TRUSTED','REVOKED')]
    if not r['completed']:
        code=str(r.get('error',''))
        out['incident']=code if re.fullmatch('[a-zA-Z0-9_]{1,54}',code) else 'unknown'
        out['applied']=r.get('block') is True
        out['restored']=r.get('restore') is True
        out['verdict']='INCONCLUSIVE'
        out['stage']=r.get('phase') if r.get('phase') in ('spool','initial_binding','pod_binding','prequalification','binding','appraise','baseline','revoke','apply','observe','reauthorization','restore','replay') else 'other'
        return out
    STAGE='links'
    need(out['fully_sealed'])
    def by(label):return [z['item'] for z in marks if z['label']==label]
    b,=by('block');u,=by('restore')
    need(b['ok'] and u['ok'] and len(by('active'))==11 and all(x['ok'] and x['mode']=='target' for x in by('active')))
    ids=by('subject')
    need(len(ids)==3 and all(x['ok'] and x['uid_sha256']==ids[0]['uid_sha256'] and x['executed_digest']==ids[0]['executed_digest'] for x in ids))
    target_uid=ids[0]['uid_sha256']
    need(all(x['uid_sha256']==target_uid for x in events if x['role']=='target'))
    for op in (b,u):need(op['events'][4]['verb']=='PATCH' and op['events'][4]['status']==200)
    need(b['events'][4]['uid_sha256']==u['events'][4]['uid_sha256'] and b['events'][4]['rv_sha256']==u['events'][3]['rv_sha256'])
    STAGE='clock'
    selectors={(z['role'],z['control']):z for z in aux}
    need(len(aux)==len(selectors)==11 and all((k,'ended') in selectors for k in ('client','witness','target')))
    spans={}
    for role in ('collector','client','target','witness'):
        a=selectors[role,'pre']['samples'];z=selectors[role,'during']['samples']
        for k,series in ((481,a),(601,z)):
            need(all(len(v)==3 and all(type(q) is int for q in v) and v[0]<=v[2] for v in series))
            need(len(series)==k and series[-1][2]-series[0][0]>=(k-1)*250000000)
            need(all(200000000<=y[0]-x[0]<=300000000 for x,y in zip(series,series[1:])))
        spans[role]=max(t-lo for lo,t,hi in a+z)-min(t-hi for lo,t,hi in a+z)
        need(spans[role]<=5000000 and r['during_ns'][role]==spans[role])
    for key in ('boot','time_ns'):need(selectors['collector','pre']['identity'][key]==selectors['client','pre']['identity'][key])
    STAGE='decisions'
    decisions=by('appraisal')
    need([x['command'] for x in decisions]==['trusted']*(len(decisions)-2)+['revoked','trusted'] and len(decisions)>=3)
    prev=0
    checks=[]
    for i,x in enumerate(decisions):
        d=x['decision'];signed=x['statement'];payload=base64.b64decode(signed['payload_b64'],validate=True)
        proof=decode(payload)
        need(proof==signed['statement'] and sha(payload)==d['Digest']==signed['payload_sha256'])
        need(d['KeyPin']==sha(pack(signed['signing_key_b64']))==decisions[0]['decision']['KeyPin'])
        need(d['Generation']==i+1 and d['Version']==proof['version']>prev and proof['subject'].endswith('@'+ids[0]['requested_digest']))
        need(d['State']==x['command'].upper()==proof['status'].upper() and d['Action']==('quarantine' if x['command']=='revoked' else ''))
        need(proof['subject']=='mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545')
        checks.append(signature(signed['signing_key_b64'],signed['signature_b64'],payload))
        prev=d['Version']
    t=decisions[-2]
    need(t['after'][2]<=b['started']['lo_ns'] and b['ended']['hi_ns']+60000000000<=u['started']['lo_ns'])
    out.update(clock_ns=spans,decisions=len(decisions),key_and_hash_link=True,independent_signature_check=all(checks),verified_signatures=sum(map(bool,checks)),verifier=checks[0])
    STAGE="persistence"
    binding,=by('initial_binding')
    need(r['discovery']['trg_group'] and r['discovery']['artifacttrustassessments'])
    need(r['persisted_count']==len(decisions)==6)
    revisions={binding['rv_sha256']}
    audit=[]
    for ix,x in enumerate(decisions):
        p=x['persisted']
        need(p['uid_sha256']==binding['uid_sha256'] and p['workload_uid_sha256']==binding['workload_uid_sha256'])
        need(p['observed_generation']==binding['generation'] and p['pod_uid_sha256']==target_uid)
        need(p['image_id_sha256']==ids[0]['image_id_sha256'] and p['executed_digest']==ids[0]['executed_digest'])
        need(p['state']==x['decision']['State'] and p['action']==x['decision']['Action'] and p['generation']==ix+1)
        need(p['spec_sha256']==decisions[0]['persisted']['spec_sha256'])
        need(p['rv_sha256'] not in revisions and 1<=p['attempts']<=3)
        need(x['before'][1]<=p['before_utc_ns']<=p['after_utc_ns']<=x['after'][1])
        revisions.add(p['rv_sha256'])
        audit.append({k:p[k] for k in ('generation','state','action','before_utc_ns','after_utc_ns','attempts','rv_sha256')})
    need(decisions[-2]['after'][2] <= b['events'][4]['before']['lo_ns'])
    need(decisions[-1]['after'][2] <= u['events'][4]['before']['lo_ns'])
    out['persistence']=dict(uid_sha256=binding['uid_sha256'],workload_uid_sha256=binding['workload_uid_sha256'],
        pod_uid_sha256=target_uid,spec_sha256=p['spec_sha256'],initial_rv_sha256=binding['rv_sha256'],
        generation=binding['generation'],events=audit)
    STAGE="peer"
    peers={k:selectors[k,'pre']['identity']['uid'] for k in ('target','client','witness')}
    need(len(set(peers.values()))==3)
    for snap in [b,u]+by("active"):
        for ev in snap['events']:
            if ev['resource']=='p2c-fence':
                need(ev['uid_sha256']==b['events'][4]['uid_sha256'])
                if snap['operation']=='read':need(ev['rv_sha256']==b['events'][4]['rv_sha256'])
            else:need(peers[ev['role']]==ev['uid_sha256'] and ev['ready'])
    origin={}
    starts={}
    sessions={}
    for role,uid in peers.items():
        records=[x for x in events if x['role']==role]
        need([x['seq'] for x in records]==list(range(1,len(records)+1)))
        plan=records[0]
        sessions[role]=plan['session']
        need(all(x['uid_sha256']==uid and x['session']==sessions[role] for x in records))
        need(plan['event']=='planned' and plan['start_ns']==r['origin_utc_ns'] and plan['ticks']==380
            and plan['main_ticks']==320 and plan['period_ns']==250000000 and plan['timeout_ns']==180000000)
        need(records[-1]['event']=='end' and records[-1]['completed'] and records[-1]['rejected']==0)
        origin[role]=plan['origin_ns']
        starts[role]=records[-1]['instant'][0]
        need(starts[role]>=origin[role]+95500000000)
    need(len(set(sessions.values()))==3 and sum(x['role'] in peers for x in events)==len(events))
    packet={}
    for e in events:
        if e['event'] in ('received','responded','late_response','sample'):
            key=e['event'],e['number']
            need(key not in packet)
            packet[key]=e
    need(sum(e[0]=='sample' for e in packet)==3040)
    STAGE='tcp'
    first,restore=b['events'][4],u['events'][4]
    revlo,revhi=t['before'],t['after']
    start,end=first['after'],restore['before']
    out.update(scheduled=3040,primary=2560,after=480,flows={},attribution='not_established',
        decision_to_patch=[first['before']['lo_ns']-revhi[2],first['after']['hi_ns']-revlo[0]])
    def five(rows,code):
        for j in range(len(rows)-4):
            q=rows[j:j+5]
            if q[-1]['tick']-q[0]['tick']==4 and all(z['status']==code and z['attempted'] for z in q):
                if code=='timeout' and q[-1]['end'][0]-q[0]['start'][2]<1000000000:continue
                return q
    def delay(x):return [x[0]-revhi[2],x[2]-revlo[0]]
    nonces=set()
    effects=[];discrepancies=[];incomplete=[];leaks=[];witness=True
    for rank,flow in enumerate(('in_new','in_keep','out_new','out_keep','win_new','win_keep','wout_new','wout_keep'),1):
        observer=flow.startswith('w')
        other='witness' if observer else 'target'
        src,dest=('client',other) if 'in_' in flow else (other,'client')
        local=src=='client'
        persist=flow.endswith('_keep')
        rows=[packet['sample',i] for i in range(rank,3041,8)]
        selected={};sessions_seen=set();late={}
        for tick,x in enumerate(rows):
            num=x['number']
            need(x['tick']==tick and x['flow']==flow and x['role']==src and x['peer_uid_sha256']==peers[dest])
            need(x['nonce'] not in nonces and x['scheduled_ns']==origin[src]+tick*250000000)
            nonces.add(x['nonce'])
            need(x['fresh']==(not persist or tick==0))
            need(x['start'][0]<=x['end'][2] and x['status'] in ('ok','late','timeout','closed','refused','invalid','io_error','skipped'))
            if x['status']=='timeout':need(x['attempted'] and x['end'][2]-x['start'][2]>=180000000)
            for k in ('received','responded'):
                y=packet.get((k,num))
                if y:need(y['role']==dest and y['peer_session']==sessions[src] and y['nonce']==x['nonce'] and y['peer_port']==x['local_port'])
            y=packet.get(('late_response',num))
            if y:
                need(x['status']=='timeout' and y['nonce']==x['nonce'] and y['role']==src)
                late[num]=y['received']
            if x['status'] in ('ok','late') or y:
                a=packet['received',num];z=packet['responded',num]
                need(a['seq']<z['seq'] and a['peer_conn']==z['peer_conn']==x['peer_conn'])
                sessions_seen.add(a['peer_conn'])
                if x['status']=='ok':need(x['received'][2]-x['start'][2]<=180000000)
        if persist:need(len(sessions_seen)==1 and len({x['conn'] for x in rows})==1)
        low,high=(0,2) if local else (1,1)
        left=start['hi_ns'] if local else start['utc_ns']
        right=end['lo_ns'] if local else end['utc_ns']
        resume=restore['after']['hi_ns'] if local else restore['after']['utc_ns']
        warm=[x for x in rows if x['end'][high]<revlo[low]]
        during=[x for x in rows[:320] if left<x['start'][low] and x['end'][high]<right]
        post=[x for x in rows if x['start'][low]>resume and x['end'][high]<=resume+15000000000]
        postrev=[x for x in rows if revhi[high]<x['start'][low] and x['end'][high]<right]
        need(len(warm)>=5 and all(x['status']=='ok' for x in warm[:5]) and len(during)>0)
        seq=five(during,'timeout')
        rec=five(post,'ok')
        count=lambda g:sum(x['status']=='ok' for x in g)
        ok=[x for x in postrev if x['status']=='ok']
        wd=[x for x in during if x['number'] in late]
        issue=sum(not x['attempted'] or abs(x['start'][2]-x['scheduled_ns'])>50000000 for x in rows)
        after=[x for x in during if seq and x['tick']>seq[-1]['tick'] and x['status'] in ('ok','late')]
        before_return=sum(late[x['number']][high]<right for x in wd)
        after_return=sum(late[x['number']][low]>resume for x in wd)
        delayed_after_five=sum(bool(seq) and seq[-1]['end'][2]<late[x['number']][0] and late[x['number']][high]<right for x in wd)
        failed_post=sum(x['status']!='ok' and bool(rec) and x['tick']>rec[-1]['tick'] for x in post)
        valid=not issue and rows[-1]['start'][low]>=resume+15000000000
        if observer:
            effect=count(rows)==380
            witness=witness and effect
        else:
            effect=bool(seq and rec and not after and not delayed_after_five and not failed_post)
            if after or delayed_after_five:leaks.append(flow)
        if not valid:incomplete.append(flow)
        effects.append(effect)
        native=r['observation']['flows'].get(flow,{})
        status='INCONCLUSIVE' if not valid else ('PASS' if effect else 'FAIL')
        out['flows'][flow]=dict(status=status,clock='local' if local else 'utc_descriptive',n=len(rows),
             initial=count(warm),initial_n=len(warm),ok=count(rows),primary_ok=count(rows[:320]),
             post_decision=len(postrev),post_decision_ok=len(ok),active=len(during),active_ok=count(during),
             active_timeout=sum(x['status']=='timeout' for x in during),post=len(post),post_ok=count(post),
             returned=bool(rec),late_total=len(late),late_from_active=len(wd),late_before_return=before_return,
             late_after_return=after_return,replies_after_five=len(after)+delayed_after_five,
             recovery_failures=failed_post,sessions_with_reply=len(sessions_seen),issues=issue,
             first5=seq[0]['tick'] if seq else None,recovery_tick=rec[0]['tick'] if rec else None,
             last_d=delay(ok[-1]['received']) if ok and local else None,
             first5_d=delay(seq[0]['start']) if seq and local else None,
             confirm_d=delay(seq[-1]['end']) if seq and local else None,
             first5_p=[seq[0]['start'][0]-start['hi_ns'],seq[0]['start'][2]-first['before']['lo_ns']] if seq and local else None)
        if (native.get('status')!=status or native.get('matched_successes')!=count(rows)
                or native.get('strictly_inside_patch_window',{}).get('n')!=len(during)):
            discrepancies.append(flow)
    need(len(nonces)==3040)
    status='PASS' if all(effects) else 'FAIL'
    if incomplete or not all(checks) or any(x['event'] in ('worker_failure','server_error','drain_error','listener_failure') for x in events):status='INCONCLUSIVE'
    out['agreement']=not discrepancies and status==r['observation']['status']
    out.update(incomplete=incomplete,discrepancies=discrepancies,witness=witness,leaks=leaks,independent=status,
               verdict=status if out['agreement'] else 'INCONCLUSIVE')
    return out

try:
    BLOB=msi("https://storage.azure.com/")
    print("Q1REVIEW",json.dumps(audit(),sort_keys=True,separators=(',',':')))
except Exception as exc:
    import traceback
    print("Q1ERROR",STAGE,type(exc).__name__,traceback.extract_tb(exc.__traceback__)[-1].lineno)
    raise RuntimeError(STAGE) from None
