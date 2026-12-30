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
def read(name):
    global STAGE
    STAGE="read"
    if not re.fullmatch(r"(opening|result)\.json|part-[0-9]{3}\.json\.gz",name):raise ValueError("filename")
    values=[]
    for a in STORES:
        h={"Authorization":BLOB,"x-ms-version":"2023-11-03","x-ms-date":email.utils.formatdate(usegmt=True)}
        _,info,b=ask("https://"+a+".blob.core.windows.net/trg-qualification-01/q1/"+name,h)
        need(info.get("x-ms-server-encrypted")=="true")
        values.append(b)
    need(len(values)==2 and values[0]==values[1])
    return values[0]
def unique(seq):
    obj=dict(seq)
    need(len(obj)==len(seq))
    return obj
def decode(raw):return json.loads(raw,object_pairs_hook=unique)
def audit():
    global STAGE
    opening=read('opening.json')
    result=read('result.json')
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
    out.update(events=len(events),marks=len(marks),clocks=len(aux),fully_sealed=len(events)==r['events'] and len(marks)==r['marked'])
    if not r['completed']:return out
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
    spans={}
    for role in ('collector','client','target','witness'):
        a=selectors[role,'pre']['samples'];z=selectors[role,'during']['samples']
        for k,series in ((481,a),(601,z)):
            need(len(series)==k and series[-1][2]-series[0][0]>=(k-1)*250000000)
            need(all(200000000<=y[0]-x[0]<=300000000 for x,y in zip(series,series[1:])))
        spans[role]=max(t-lo for lo,t,hi in a+z)-min(t-hi for lo,t,hi in a+z)
        need(spans[role]<=5000000 and r['during_ns'][role]==spans[role])
    for key in ('boot','time_ns'):need(selectors['collector','pre']['identity'][key]==selectors['client','pre']['identity'][key])
    STAGE='decisions'
    decisions=by('appraisal')
    need([x['command'] for x in decisions]==['trusted']*(len(decisions)-2)+['revoked','trusted'] and len(decisions)>=3)
    prev=0
    for i,x in enumerate(decisions):
        d=x['decision'];signed=x['statement'];payload=base64.b64decode(signed['payload_b64'],validate=True)
        proof=decode(payload)
        need(proof==signed['statement'] and sha(payload)==d['Digest']==signed['payload_sha256'])
        need(d['KeyPin']==sha(pack(signed['signing_key_b64']))==decisions[0]['decision']['KeyPin'])
        need(d['Generation']==i+1 and d['Version']==proof['version']>prev and proof['subject'].endswith('@'+ids[0]['requested_digest']))
        need(d['State']==x['command'].upper()==proof['status'].upper() and d['Action']==('quarantine' if x['command']=='revoked' else ''))
        prev=d['Version']
    t=decisions[-2]
    need(t['after'][2]<=b['started']['lo_ns'] and b['ended']['hi_ns']+60000000000<=u['started']['lo_ns'])
    out.update(clock_ns=spans,decisions=len(decisions),key_and_hash_link=True,independent_signature_check=False)
    STAGE='sampling'
    for role in ('target','witness','client'):
        seq=[x['seq'] for x in events if x['role']==role]
        need(sorted(seq)==list(range(1,len(seq)+1)))
    out['flows']={}
    for flow in ('target_new','target_keep','witness_new','witness_keep'):
        rows=sorted((x for x in events if x['event']=='sample' and x['flow']==flow),key=lambda z:z['tick'])
        need(len(rows)==520 and len({x['tick'] for x in rows})==520 and all(x['attempted'] for x in rows))
        need(all(0<y['start']['mono_hi_ns']-x['start']['mono_hi_ns']<=500000000 for x,y in zip(rows,rows[1:])))
        active=b['ended']['hi_ns'];end=active+60000000000
        full=[x for x in rows if active<=x['start']['mono_lo_ns'] and x['end']['mono_hi_ns']<end]
        counts=dict(collections.Counter(x['status'] for x in full))
        data=dict(n=len(rows),ok=sum(x['status']=='ok' for x in rows),full=len(full),under_policy=counts)
        first=next((x for i,x in enumerate(full[:-4]) if all(z['status']=='timeout' for z in full[i:i+5])),None)
        if first:
            data['start_five_after_decision_bounds_ns']=[first['start']['mono_lo_ns']-t['after'][2],first['start']['mono_hi_ns']-t['before'][0]]
            data['later_success']=sum(x['status']=='ok' and x['tick']>first['tick'] for x in full)
        after=[x for x in rows if u['ended']['hi_ns']<=x['start']['mono_lo_ns'] and x['end']['mono_hi_ns']<u['ended']['hi_ns']+15000000000]
        data['recovery']=any(all(z['status']=='ok' for z in after[j:j+5]) for j in range(len(after)-4))
        out['flows'][flow]=data
    return out
try:
    BLOB=msi("https://storage.azure.com/")
    print("Q1REVIEW",json.dumps(audit(),sort_keys=True,separators=(',',':')))
except Exception as exc:
    print("Q1ERROR",STAGE,type(exc).__name__,getattr(exc,"code",0))
    raise RuntimeError(STAGE) from None
