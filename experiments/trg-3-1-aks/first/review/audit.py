"""Azure Automation, Q1. Read-only twin evidence replay. Public output contains aggregates only."""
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

REVISION="41e02950117a1a20d9262d3f2f96725760519d2d"
def read(name,optional=False):
    global STAGE
    STAGE="read"
    if not re.fullmatch(r"(opening|result)\.json|part-[0-9]{3}\.json\.gz",name):raise ValueError("filename")
    values=[]
    for a in STORES:
        h={"Authorization":BLOB,"x-ms-version":"2023-11-03","x-ms-date":email.utils.formatdate(usegmt=True)}
        code,info,b=ask("https://"+a+".blob.core.windows.net/trg-qualification-01/q1/"+name,h,codes=(200,404) if optional else (200,))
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
    need(decode(opening)['revision']==REVISION and r['scope']=='aks-q1-trg31-signed' and r['in_matrix'] is False)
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
    if not r['completed']:
        out['verdict']='INCONCLUSIVE'
        out['stage']=r.get('phase') if r.get('phase') in ('spool','pod_binding','prequalification','binding','appraise','baseline','revoke','apply','observe','reauthorization','restore','replay') else 'other'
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
    need(len(aux)==len(selectors)==8)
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
    STAGE='sampling'
    ids={}
    sessions={}
    service={}
    for role in ('target','witness','client'):
        stream=[x for x in events if x['role']==role]
        need([x['seq'] for x in stream]==list(range(1,len(stream)+1)))
        ids[role]=selectors[role,'pre']['identity']['uid']
        sessions[role]=stream[0]['session']
        need(all(x['uid_sha256']==ids[role] and x['session']==sessions[role] for x in stream))
        need(all(x['event'] not in ('saturated','worker_error') for x in stream))
        if role=='client':
            plan=stream[0]
            need(plan['event']=='planned' and plan['ticks']==520 and plan['period_ns']==250000000 and plan['timeout_ns']==180000000)
            need(stream[-1]['event']=='client_end' and stream[-1]['completed'] is True)
            need(plan['origin_ns']+130000000000>=u['ended']['hi_ns']+15000000000)
        else:
            need(stream[0]['event']=='listening' and stream[0]['port']==8080)
            for x in stream:
                if x['event'] in ('received','responded'):
                    key=(x['number'],x['event'])
                    need(key not in service and x['flow'].startswith(role+'_'))
                    service[key]=x
    need(len(set(ids.values()))==len(set(sessions.values()))==3)
    for op in (b,u,*by('active')):
        for ev in op['events']:
            if ev['resource']!='q1-fence':need(ids[ev['role']]==ev['uid_sha256'])
            elif op['operation']=='read':
                need(ev['mode']=='target' and ev['uid_sha256']==b['events'][4]['uid_sha256'] and ev['rv_sha256']==b['events'][4]['rv_sha256'])
    need(all(x['role'] in ids for x in events))
    out['flows']={}
    def first5(seq,state):
        for j in range(len(seq)-4):
            group=seq[j:j+5]
            if (all(x['status']==state for x in group) and all(
                    y['tick']==x['tick']+1 and y['start']['mono_hi_ns']-x['start']['mono_lo_ns']<=500000000
                    for x,y in zip(group,group[1:]))):
                return group
    def times(v):
        return [v['mono_lo_ns']-t['after'][2],v['mono_hi_ns']-t['before'][0]]
    def window(a,z):
        return [x for x in rows if a<=x['start']['mono_lo_ns'] and x['end']['mono_hi_ns']<z]
    out['decision_to_patch_bounds_ns']=[b['events'][4]['before']['lo_ns']-t['after'][2],b['events'][4]['after']['hi_ns']-t['before'][0]]
    out['action_t0_width_ns']=t['after'][2]-t['before'][0]
    flows=['target_new','witness_new','target_keep','witness_keep']
    witness=True
    ambiguous=False
    blocked=[]
    for i,flow in enumerate(flows):
        rows=[x for x in events if x['event']=='sample' and x['flow']==flow]
        need([x['tick'] for x in rows]==list(range(520)))
        need(all(0<y['start']['mono_hi_ns']-x['start']['mono_hi_ns']<=500000000 for x,y in zip(rows,rows[1:])))
        prev=None
        for x in rows:
            need(x['peer_uid_sha256']==ids[flow.split('_')[0]])
            need(x['role']=='client' and x['number']==4*x['tick']+1+i and x['attempted'] is True)
            need(x['scheduled_ns']==plan['origin_ns']+x['tick']*250000000)
            need(x['scheduled_ns']<=x['start']['mono_lo_ns']<=x['end']['mono_hi_ns'])
            keep=flow.endswith('_keep') and prev is not None and prev['status']=='ok'
            need(x['fresh']==(not keep) and x['client_conn']==(prev['client_conn'] if prev else 0)+int(not keep))
            if x['status'] in ('ok','late'):
                server=flow.split('_')[0]
                need(x['server_session']==sessions[server])
                a=service[x['number'],'received'];z=service[x['number'],'responded']
                need(a['seq']<z['seq'] and a['client_session']==z['client_session']==sessions['client'])
                need(all(a[k]==x[k]==z[k] for k in ('server_conn','server_index','flow')))
                need(not keep or prev['server_conn']==x['server_conn'])
                need((x['received']['mono_hi_ns']-x['start']['mono_hi_ns']<=180000000)==(x['status']=='ok'))
            if x['status']=='timeout':
                need(x['elapsed_ns']>=180000000)
            if x['status'] not in ('timeout','ok','closed','refused'):ambiguous=True
            prev=x
        active=b['ended']['hi_ns']
        full=window(active,active+60000000000)
        before=window(plan['origin_ns'],b['started']['lo_ns'])
        after=window(u['ended']['hi_ns'],u['ended']['hi_ns']+15000000000)
        need(len(before)>=120 and all(x['status']=='ok' for x in before))
        if flow.endswith('_keep'):need(sum(x['fresh'] for x in before)==1)
        if flow.startswith('witness'):
            w=[x for x in rows if x['scheduled_ns']<u['ended']['hi_ns']+15000000000]
            witness &= all(x['status']=='ok' for x in w)
            if flow.endswith('_keep'):witness &= sum(x['fresh'] for x in w)==1
        data=dict(n=len(rows),ok=sum(x['status']=='ok' for x in rows),full=len(full),
                  under_policy=dict(collections.Counter(x['status'] for x in full)),
                  existing_ok=sum(not x['fresh'] and x['status']=='ok' for x in full),
                  new_ok=sum(x['fresh'] and x['status']=='ok' for x in full))
        first=first5(full,'timeout')
        if first:
            data['start_five_after_decision_bounds_ns']=times(first[0]['start'])
            data['confirmation_bounds_ns']=times(first[-1]['end'])
            data['later_success']=sum(x['status'] in ('ok','late') and x['tick']>first[-1]['tick'] for x in full)
        ok=[x for x in full if x['status'] in ('ok','late')]
        if ok:data['last_response_bounds_ns']=times(ok[-1]['received'])
        if flow.startswith('target'):blocked.append(bool(first and not data['later_success']))
        data['recovery']=bool(first5(after,'ok'))
        out['flows'][flow]=data
        native=r['observation']['flows'].get(flow)
        if native:
            need(native['blocked']['counts']==data['under_policy'])
            need(bool(native['first_five'])==bool(first))
            need(bool(native['first_recovery_five'])==data['recovery'])
    need(sum(1 for x in events if x['event']=='sample')==2080)
    out['witness']=bool(witness)
    out['recovered']=all(v['recovery'] for v in out['flows'].values())
    status='inconclusive'
    if all(checks) and witness and out['recovered'] and not ambiguous:
        if all(blocked):status='observed_loss'
        elif any(out['flows'][f].get('last_response_bounds_ns') for f in ('target_new','target_keep')):status='reachable'
    out['independent']=status
    out['agreement']=status==r['observation']['status']
    out['verdict']='INCONCLUSIVE' if status=='inconclusive' or not out['agreement'] else ('PASS' if status=='observed_loss' else 'FAIL')
    out['causal']='not_established'
    return out

try:
    BLOB=msi("https://storage.azure.com/")
    print("Q1REVIEW",json.dumps(audit(),sort_keys=True,separators=(',',':')))
except Exception as exc:
    print("Q1ERROR",STAGE,type(exc).__name__,getattr(exc,"code",0))
    raise RuntimeError(STAGE) from None
