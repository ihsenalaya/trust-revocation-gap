# SPDX-License-Identifier: Apache-2.0
"""Azure Automation. P5 audit from two immutable archives, no cluster client.
HG checks one bounded lot of HC ranks (5-60) and its chain to a pinned HD guard version.
No code is imported from the collector. No execution of the acquired archives.
Output is restricted to public plan fields, hashes, counts and intervals.
"""
import base64, collections, datetime, email.utils, hashlib, json, math, os, random, re, time, urllib.error, urllib.request, zlib
from statistics import mean, median
STORES=__LAB_STORES__
START=time.monotonic()
STAGE="entry"
def need(ok):
    if not ok: raise ValueError(STAGE)
def pack(x):
    return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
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

REVISION="__HC_REVISION__"
PINS=__HC_PINS__
FIRST=int("__HC_FIRST__")
LAST=int("__HC_LAST__")
PRIOR="__HC_PREVIOUS_SHA256__"
UNTIL="__HC_UNTIL__"
SESSION_FIRST=int("__HD_SESSION_FIRST__")
SESSION_LAST=int("__HD_SESSION_LAST__")
SESSION_SEED="__HD_SESSION_SEED__"
GUARD_VERSION="__HG_GUARD_VERSION__"
DRIVER="sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824"
LEGACY_REVISION='f83d35977e26197181588467abc2880632b45f7d'
LEGACY_PIN='074155c3b2c418cb0f7110a46e9153d97064860e86c314b760ccaf3eb75aad18'
BATCH=None
LINK=None
def storage(prefix,name,optional=False):
    global STAGE
    STAGE="read"
    slot=re.fullmatch(r'hc/r(0[1-9]|[1-5][0-9]|60)',prefix)
    need(slot and SESSION_FIRST-1<=int(slot[1])<=LAST)
    if prefix==PREFIX:
        need(re.fullmatch(r"(?:opening|clock-pre|clock|result)\.json|hc[ua]"+slot[1]+
                          r"/(?:(?:plan|result)\.json|evidence\.json\.gz(?:\.[0-9]{3})?)",name))
    else:
        need(name in ('opening.json','result.json') or (int(slot[1])<FIRST and
             re.fullmatch(r'hc[ua]'+slot[1]+r'/result\.json',name)))
    need(type(STORES) is list and len(set(STORES))==len(STORES)==2)
    values=[]
    for a in STORES:
        need(re.fullmatch(r"[a-z0-9]{3,24}",a))
        h={"Authorization":BLOB,"x-ms-version":"2023-11-03","x-ms-date":email.utils.formatdate(usegmt=True)}
        code,info,b=ask("https://"+a+".blob.core.windows.net/trg-qualification-01/"+prefix+"/"+name,h,codes=(200,404) if optional else (200,))
        if code==404:
            need(info.get('x-ms-error-code')=='BlobNotFound')
            values.append(None)
            continue
        need(info.get("x-ms-server-encrypted")=="true")
        values.append(b)
    need(len(values)==2 and values[0]==values[1])
    return values[0]
def read(name,optional=False):
    return storage(PREFIX,name,optional)

def unique(seq):
    obj=dict(seq)
    need(len(obj)==len(seq))
    return obj
def nonfinite(value):
    raise ValueError(STAGE)
def decode(raw):
    return json.loads(raw,object_pairs_hook=unique,parse_constant=nonfinite)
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


S=10**9
PERIOD=250_000_000
LIMIT=5*2**20
CAMPAIGN='trg31-hc'
PAIR=None
VERSION='AKS-3.1-multi'
DURATION=72
BINARY=PINS['operator_sha256']
FLAGS=['--metrics-bind-address=127.0.0.1:18771','--health-probe-bind-address=127.0.0.1:18772',
       '--max-concurrent-reconciles=1','--leader-elect=false']
RUNS=()
RANK=0
PREFIX=TAG=None
BUDGET=WARMUP=0
CONFIG=ATA_PREFIX=None
QUEUE=None
VERSIONS={'1.0':'1e2da9ff8bfb803388e8a11055b2a68ebee89d2959298f4f29e5233265fddfb3',
          '1.1':'92a99de708975dc80814ee51ebf30a5570d218e22875632a8bdc36e3c8f718c0',
          '2.2-kind':'dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b'}
RUNNER=PINS['runner_sha256']
DUAL=PINS['dual_sha256']
MODULES=PINS['modules']
UNCHANGED={
    'primary.jsonl':'40dd935611fa2681ed580c73b4cc63f888edd3c7f2c0ef5afe3dc652e774ce52','images.py':'aa65030a5092a4bda7575c309681ae825e51ec28d25478477d5e7220bd9667fb',
    'src/p5_live.py':'b6d4113a2a79213dd526162065713bf8b0bc91ec08603c784976a52c1d66a862',
    'src/p5_source.py':'474432c6d29b958d8bb11c595c9bf76568f5d766be97d11574238b770e0a5ef9',
    'src/p5_accounting.py':'de82f7cf4caaf32fa43a361f2bcba9055c247fc35c111623962e6686e0542789',
    'src/p5.py':'4f137ec634156563f6aca675d302735709318cbbedca0b3023159246b0abca2e',
    'work/scripts/phase10/evidence_source.py':'b9afc7df4540c9e06fd6031045ae924a9547689885bdbfb77aa20b0b50374bd0',
}
UNCHANGED.update({
    'arm.py':'f29c17071d114ffa40736475fd9d14cdcf2fe2ce5265be82d9744ae8019fb656',
    'build.py':'fa823d189fc83b97f66262ed51063f5cd7b66b6c1fef197192d6ec30f07101e1',
    'multi.py':'90f1fc2efbb85389134efb91900f78b029ecd95964ce20e3fc1acbaba813a411',
    'plan.py':'6bd2ca0dc539e1a8e84c462456a595a2e5189499fa57f157cf624515def49236',
})
CLASSES=('High','Medium','Low')
SLOTS={c.lower()+'-'+str(i):c for c in CLASSES for i in range(1,5)}
# Public ordered inventory of OCI manifest and config hashes.
PAIRS = (
    ("8c07cbfaf0baa3598dd780f788ce88caf74cc26e4d8cf9c0ab73a2fbc337c620",
     "324712fb61971664d40e7e2d97626d920d02cbc6516f27e753aea4b8dc5023da"),
    ("1e049dc9ffca402bf5f6ba442d172401b6c28e1c5c587e1c46b883e9f4549957",
     "3b35a5e0a2ffbdbf1895acff440b38852db20d4fe5fe7b114a460f893d42e256"),
    ("2486d91f219e24c6219ebcdf6e90b23ae5fda376396a71a7d1aac7b2d50b2a78",
     "3454834e828f9c4bf3dd8169b1604d57c98f052d2e1050958e3d18c57b9625e0"),
    ("bc6a8e19ae79b9db0ccc2b914f583707b3c6600e7c3f6b38030910cedc4cdd74",
     "60c1de399845b427005609163632fae0e641cae9f1786f38b459df241e3af2cb"),
    ("1d8cf55544940c3a6c675a8eef5eab2801f2faae3336d0838526900bc816fd68",
     "8672965f0e7f8590a96c368bfd1d6f5f3072ba4686675aadfe1e50325e399f90"),
    ("3e68edf5f15ac36da1731bab4ffd4d608347db1119020a6d5303b9572a0c3639",
     "b03183211eb2c0e644b799b12199955fbdf6c0aa51c43993cb57adf30cae7aa8"),
    ("c9319dad37142ac497418d2bcb35e57e9fa2e2bd0d2da32044a1ba8c6e0e539d",
     "c3851cb06384a9810ae14bd22b770563aea3912cda7a15570e31526f780995c3"),
    ("6c677785178b2bea72e35c29773187a143513b405e7b2bfb674610b1bcb33314",
     "fde70e4fda426b45839467cf0daa213999e6c4eacef7d0b8e8f153613e3684ba"),
    ("95dade1ac83fe50a9267c62c8fe3c4f7a2d7fe34058651503a8c11f6a58690c4",
     "1ce18a55c45ac0c4ff13aa126ed3643ea32e4a0b624e17aef74a2f976439e0e3"),
    ("dde7c683fb54b389b912cd0932e3499ae1c9c375d0f1d24cd2fefe490d2b8417",
     "0c59b7ead7bb56a3ae44ed0a4ae0e5c5adcaed5a5d1a10cd1a4bc3f730f1db61"),
    ("4e142b9ba0666894b5e26f94ed89897120beb18bb55de76e8bb651b9620db5be",
     "941309ab558afd4862130009952c2a57ac0514f44ffeabca93ad52185f172b25"),
    ("34ede9d1523ba84b48239074d0bba742b24f391d1dcfe7c702482cf8c3593d8e",
     "af53d95b8081433025b14039c6f304b1c440c415e42c6716f35f5c6949cc1970"),
)


def uint(n,minimum=0):
    return type(n) is int and minimum<=n<2**63

def hex64(value):
    return isinstance(value,str) and re.fullmatch('[a-f0-9]{64}',value)

def exact(x,y):
    # JSON values with distinct booleans and numeric types must not compare equal.
    return pack(x)==pack(y)

def checked64(s):
    b=base64.b64decode(s,validate=True)
    need(base64.b64encode(b).decode()==s)
    return b

def lines(b):
    need(b and b.endswith(b'\n'))
    return [decode(x) for x in b.splitlines()]

def receipt(name,pin):
    raw=read(name)
    need(raw and sha(raw)==pin)
    return decode(raw)

def utc(s):
    parts=re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(?:Z|\+00:00)',s)
    need(parts)
    d=datetime.datetime.fromisoformat(parts[1]+'+00:00')
    return int(d.timestamp())*S+int((parts[2] or '').ljust(9,'0'))

def triple(row):
    need(type(row) is list and len(row)==3 and all(uint(v,1) for v in row) and row[0]<=row[2])
    return row

def mono(x):
    need(uint(x['mono_ns'],1) and uint(x['utc_ns'],1) and utc(x['utc'])==x['utc_ns'])
    return x['mono_ns']

def bounds(x):
    a=mono(x['start']);b=mono(x['end'])
    need(a<=b)
    return a,b

def clock(proof,identity,prefix=None):
    global STAGE
    STAGE='clock'
    rows=proof['samples']
    need(proof['error'] is None and proof['identity']==identity and proof['count']==len(rows)>=481)
    need(proof['period_ns']==PERIOD and proof['pre_count']==481 and proof['threshold_ns']==5000000)
    if prefix is not None:need(rows[:len(prefix)]==prefix)
    for i,t in enumerate(rows):
        triple(t)
        need(t[2]-rows[0][0]>=i*PERIOD)
        if i:need(200000000<=t[0]-rows[i-1][0]<=300000000)
    need(proof['span_ns']==max(t-a for a,t,b in rows)-min(t-b for a,t,b in rows)<=5000000)
    return rows

def main_queue():
    # Reconstruct the frozen accelerated main seed, independently of the records.
    rng=random.Random('trg.p5.v2:20261227')
    pairs=[]
    for budget in (120,180):
        orders=[['PeriodicUniform','Adaptive'],['Adaptive','PeriodicUniform']]*15
        rng.shuffle(orders)
        for i,order in enumerate(orders,1):
            ident=f'p5v3-{budget}-{i:02d}'
            events=[dict(slot=k,criticality=c,event_id=ident+'-'+k,offset_ms=rng.randrange(10000,28000))
                    for k,c in SLOTS.items()]
            pairs.append(dict(pair_id=ident,order=order,budget_cpm=budget,duration_s=DURATION,
                              warmup_ms=random.Random('trg.p5.shift:20261227:'+ident).randrange(4000),
                              events=sorted(events,key=lambda obj:obj['offset_ms'])))
    rng.shuffle(pairs)
    pair=pairs[0]
    need(pair['pair_id']=='p5v3-120-07' and pair['warmup_ms']==3109 and pair['budget_cpm']==120)
    need(pair['order']==['Adaptive','PeriodicUniform'] and [e['offset_ms'] for e in pair['events']] ==
         [10790,11933,12033,18604,21978,22335,22869,23563,23872,25464,26820,26864])
    need(len(pairs)==60 and len({p['pair_id'] for p in pairs})==60)
    return pairs

def select_rank(rank):
    global RANK,PREFIX,TAG,BUDGET,WARMUP,CONFIG,ATA_PREFIX,RUNS,PAIR
    pair=QUEUE[rank-1]
    RANK=rank;TAG=f'r{rank:02d}';PREFIX='hc/'+TAG
    BUDGET=pair['budget_cpm'];WARMUP=pair['warmup_ms'];PAIR=pair['pair_id']
    CONFIG='trustgap-controlled-evidence-'+TAG
    ATA_PREFIX='p5-'+TAG+'-'
    RUNS=[]
    for strategy in pair['order']:
        suffix='a' if strategy=='Adaptive' else 'u'
        RUNS.append(('hc'+suffix+TAG[1:],strategy,'trg31-hc-'+suffix))

def tau_s(strategy):
    return (1080 if strategy=='Adaptive' else 720)//BUDGET

def validate_plan(plan,info,opening_sha,pre_sha,prior_sha):
    global STAGE
    STAGE='plan'
    name,strategy,ns=info
    registry=plan['registry']
    need(re.fullmatch(r'[a-z0-9]{5,50}\.azurecr\.io',registry))
    refs={};ids={}
    for slot,(manifest,config) in zip(SLOTS,PAIRS):
        ref=registry+'/trg/p5@sha256:'+manifest
        refs[slot]=ref
        ids[ref]=['sha256:'+manifest,'sha256:'+config]
    pair=QUEUE[RANK-1];events=pair["events"]
    need(all(hex64(v) for v in [RUNNER,DUAL,BINARY,*MODULES.values()]))
    need(set(MODULES)==set(UNCHANGED))
    need(all(MODULES[k]==v for k,v in UNCHANGED.items()))
    link=plan['lineage']
    index=RUNS.index(info)
    pins=plan['lineage_pins']
    need(type(pins) is list and len(set(pins))==len(pins)==120 and all(hex64(h) for h in pins))
    need(sha(pack(pins))==PINS['lineage_sha256'])
    need(sha(pack(link))==pins[2*RANK-2+index] and link['series_position']==2*RANK-1+index)
    unit=PAIR+'-'+strategy.lower()
    need(link['block_position']==index+1 and link['bloc']=='historique_31-p5-'+str(RANK) and
         link['source_sha256']=='ac50a6f2b1ad61e8ead69e9833a2a411c510b6f3c19d9ef42d84d5d087cb5bbe'
         and link['primary_sha256']==MODULES['primary.jsonl'] and link['id']==unit)
    src=link['version_source']
    pos=link['position_source']
    # The 420-position treatment has no P5 arm in the 2.5-kind stratum.
    need(uint(pos,1) and pos<=380 and src==('1.0' if pos<=147 else '1.1' if pos<=184 else '2.2-kind'))
    need(src==('1.0' if RANK<=22 else '1.1' if RANK<=28 else '2.2-kind'))
    need(link['source_commit']=='76c01618f5ec49505b9accba4ce3d8e60745bc19')
    need(link['version']==VERSION and link['famille']=='historique_31' and link['serie']=='p5'
         and src in VERSIONS and link['etape']=='main' and link['protocole_sha256']==VERSIONS[src])
    stim=link['stimulus']
    need(stim['id']==unit and stim['exp']=='p5' and stim['strategy']==strategy and stim['block']==RANK and
         exact(stim['pair'],pair) and link['execution']['workers']==1 and
         exact(link['execution']['window'],dict(duration_s=DURATION,events=events,warmup_ms=WARMUP)))
    expected=dict(schema='trg.aks.hc.plan/1',campaign=CAMPAIGN,protocol=VERSION,
        version=VERSION,famille='historique_31',serie='p5',rank=RANK,unit=unit,lineage=link,
        batch=BATCH,predecessor=LINK,lineage_pins=pins,
        warmup_ms=WARMUP,version_source=src,target='aks',revision=REVISION,operator_sha256=BINARY,operator_flags=FLAGS,modules=MODULES,
        runner_sha256=RUNNER,dual_sha256=DUAL,registry=registry,images=list(refs.values()),image_ids=ids,
        slots=list(SLOTS),pair=pair,duration_s=DURATION,events=events,pilot=False,calibration=False,
        opening_sha256=opening_sha,pre_sha256=pre_sha,attempt=name,strategy=strategy,namespace=ns,
        previous_result_sha256=prior_sha)
    need(exact(expected,plan))
    return refs

def archive(state):
    global STAGE
    name=state['attempt']
    parts=state['parts']
    need(state['archive_verified'] is True and 0<len(parts)<=8)
    bundle=bytearray()
    for i,p in enumerate(parts):
        part='evidence.json.gz'+('.%03d'%i if len(parts)>1 else '')
        need(p['name']==part)
        b=read(name+'/'+part)
        STAGE='archive'
        need(p['bytes']==len(b) and sha(b)==p['sha256'] and 0<len(b)<=LIMIT)
        if i+1<len(parts):need(len(b)==LIMIT)
        bundle.extend(b)
    need(sha(bundle)==state['compressed_sha256'])
    dec=zlib.decompressobj(wbits=31)
    data=dec.decompress(bundle,64*2**20+1)
    need(dec.eof and len(data)<=64*2**20 and not dec.unused_data and not dec.unconsumed_tail)
    envelope=decode(data)
    need(list(envelope)==['files'])
    paths={'clock.json':'clock','logs/identities.jsonl':'ids','logs/multi.jsonl':'multi_log',
           'raw/'+name+'/multi.json':'inventory'}
    for tag in ('status','collector','transport'):
        paths['logs/'+name+'-'+tag+'.jsonl']=tag
    for path in ('p5.jsonl','p5-arm.jsonl','source/public.raw','source/evidence_log.jsonl','source/access.jsonl'):
        paths['raw/'+name+'/'+path]=path.split('/')[-1].split('.')[0]
    files=envelope['files']
    need(set(files)==set(state['files']) and set(files)<=set(paths))
    need(sorted(state['absent'])==sorted(set(paths)-set(files)))
    result={}
    for path,encoded in files.items():
        raw=checked64(encoded)
        need(exact(state['files'][path],dict(bytes=len(raw),sha256=sha(raw))))
        result[paths[path]]=raw
    if state['completed']:
        need(not state['absent'] and all(result.values()) and sha(result['p5-arm'])==state['arm_sha256'])
    return result

def signed(doc,pub,subjects):
    s=doc['statement']
    payload=checked64(doc['payload_b64'])
    v=s['version']
    need(s['subject'] in subjects and uint(v) and v in (1,2))
    need(s['status']==('trusted' if v==1 else 'revoked'))
    need(checked64(doc['signing_key_b64'])==pub and sha(payload)==doc['payload_sha256'])
    need(payload==pack(s) and utc(s['issued_at'])>0)
    engine=signature(doc['signing_key_b64'],doc['signature_b64'],payload)
    need(engine)
    return engine

def stream(rows,attempt,host,ids):
    for i,x in enumerate(rows,1):
        need(x['seq']==i and x['host']==host and x['target']=='aks' and x['campaign']==CAMPAIGN)
        need(re.fullmatch('[0-9a-f]{32}',x['event_id']) and x['event_id'] not in ids)
        ids.add(x['event_id'])
        need(x['status']=='OK' and x['returncode']==0 and x['error'] is None)
        need(x.get('attempt',x.get('attempt_id'))==attempt)
        bounds(x)

def source(files,refs,state,host,event_ids,window):
    global STAGE
    STAGE='signature'
    pub=files['public']
    need(len(pub)==32 and sha(pub)==state['key_sha256'])
    issuance=lines(files['evidence_log'])
    need(len(issuance)==24)
    history={}
    for doc in issuance:
        engine=signed(doc,pub,refs.values())
        s=doc['statement']
        ref=s['subject'];v=s['version']
        need((ref,v) not in history and (v==1 or (ref,1) in history))
        history[ref,v]=doc
    STAGE='source'
    access=lines(files['access'])
    stream(access,state['attempt'],host,event_ids)
    posts={};reads=[];commits={};trusted=set()
    for a in access:
        need(a['scope']=='raw' and a['observer']=='signed_source' and a['http_code']==200)
        doc=a['record']
        ref=a['subject'];key=(ref,doc['statement']['version'])
        # The fsync time only occurs in the response envelope. It is not signed.
        body={k:v for k,v in doc.items() if k!='server_committed_at'}
        need(exact(body,history[key]))
        committed=doc['server_committed_at']
        need(commits.setdefault(key,committed)==committed)
        issued=utc(doc['statement']['issued_at'])
        need(issued<=utc(committed)<=a['end']['utc_ns'])
        lo,hi=bounds(a)
        if a['route']=='get':
            need(a['method']=='GET')
            reads.append(a)
            if hi<=window[0]:
                need(key[1]==1)
                trusted.add(ref)
        else:
            need((a['route'],a['method'])==('revoke','POST') and key[1]==2 and ref not in posts)
            need(window[0]<=lo<=hi<=window[1] and a['start']['utc_ns']-1000<=issued)
            posts[ref]=a
    need(set(posts)==trusted==set(refs.values()))
    for r in reads:
        a,b=bounds(r);l,h=bounds(posts[r['subject']])
        # A concurrent GET may return either version. An unambiguous replay may not.
        need(a<h or r['record']['statement']['version']==2)
        need(b>l or r['record']['statement']['version']==1)
    return posts,reads,engine

def metrics(m,identity,strategy):
    need(m['operator_identity']==identity)
    found={}
    for line in m['lines']:
        if line.startswith('process_start_time_seconds '):
            need('process' not in found)
            found['process']=line.split()[1]
            need(math.isfinite(float(found['process'])) and float(found['process'])>0)
            continue
        if not line.startswith('trustgap_collector_calls'):continue
        parsed=re.fullmatch(r'trustgap_collector_calls(_skipped)?_total\{([^}]*)\}\s+(\S+)(?:\s+\d+)?',line)
        need(parsed and sorted(parsed[2].split(','))==[
            'scheduling_strategy="'+strategy+'"','source_type="ControlledEvidence"'])
        key='skipped' if parsed[1] else 'calls'
        number=float(parsed[3])
        need(key not in found and number.is_integer() and number>=0)
        found[key]=int(number)
    found.setdefault('skipped',None)
    need({'skipped','calls','process'}==set(found))
    need(all(exact(m[k],v) for k,v in found.items()))
    return found

def main_log(files,plan,state,refs,identity):
    global STAGE
    STAGE='journal'
    rows=lines(files['p5'])
    host=rows[0]['host'];ids=set()
    name,strategy,ns=(plan[k] for k in ('attempt','strategy','namespace'))
    fields=dict(target='aks',campaign=CAMPAIGN,attempt_id=name,namespace=ns,
                pair_id=PAIR,strategy=strategy,budget_cpm=BUDGET,pilot=False,
                hc_rank=RANK,hc_evidence_name=CONFIG,
                calibration=False,supplementary=False,host=host,clock_resolution_s=rows[0]['clock_resolution_s'])
    stream(rows,name,host,ids)
    by=collections.defaultdict(list)
    codes={'config-absent':404,'config-create':201,'config-confirm':200,
           'rank-inventory':200,'deployments':200,'replicasets':200,'pods':200,'assessments-before':200,
           'assessments':200,'revoke':200,'metrics':200}
    for x in rows:
        kind=x['name']
        need(kind in codes or kind in ('plan','prepared','operator','collector','accounting','finished','window-shift'))
        need(x['code']==codes.get(kind) and all(exact(x[k],v) for k,v in fields.items()))
        need(state['started'][2]<=bounds(x)[0]<=bounds(x)[1]<=state['ended'][0])
        by[kind].append(x)
    def single(k):
        x,=by[k]
        return x['result']
    need([r['name'] for r in rows[:3]]==['config-absent','plan','deployments'])
    need([r['name'] for r in rows[-3:]]==['collector','accounting','finished'])
    need(single('config-absent')=={'absent':True})
    expected=[]
    for slot,ref in refs.items():
        expected.append(dict(criticality=SLOTS[slot],schedulingStrategy=strategy,
            stalenessBudget=str(tau_s(strategy))+'s',
            sources=[dict(type='ControlledEvidence',degradedCeiling=str(1080//BUDGET)+'s',untrustedCeiling='120s')],
            enforcementPolicy=dict(onRevoked='audit',onDegraded='audit',onUntrusted='audit'),
            artifactRef=ref,workload=dict(kind='Deployment',name='p5-'+slot,namespace=ns)))
    need(exact(single('plan'),dict(refs=refs,specs=expected,duration_s=DURATION,warmup_ms=WARMUP,events=plan['events'],
        columns=['slot','uid','rv','generation','observed_generation','state','action',
                 'evidence_timestamp','last_checked_at','deletion'])))
    STAGE='bindings'
    pre=single('prepared')
    inventory=single('rank-inventory')
    need(inventory['rank']==TAG and hex64(inventory['sha256']) and inventory['counts'][TAG]==12)
    need(all(re.fullmatch('r[0-9]{2}',k) and 1<=int(k[1:])<=LAST and n==12
             for k,n in inventory['counts'].items()))
    need(all(inventory['counts'].get(f'r{i:02d}')==12 for i in range(FIRST,LAST+1)))
    need(pre['assessment_names']=={k:ATA_PREFIX+k for k in SLOTS})
    cfg=single('config-create')
    need(cfg==single('config-confirm')==pre['config'] and cfg['uid'] and cfg['rv']
         and cfg['key_sha256']==state['key_sha256'] and pre['image_ids']=={ref:sorted(set(pins)) for ref,pins in plan['image_ids'].items()} and all(len(pins)==len(set(pins))==2 for pins in plan['image_ids'].values()))
    pins={}
    def bind(kind,slot,uid):
        need(uid and pins.setdefault((kind,slot),uid)==uid)
    for k in ('deployments','assessments-before','replicasets'):
        need(by[k] and set(by[k][-1]['result'])==set(refs))
        for r in by[k]:
            for slot,x in r['result'].items():
                bind(k,slot,x['uid'])
                need(slot in refs and x['rv'])
                base=(ATA_PREFIX if k=='assessments-before' else 'p5-')+slot
                if k=='replicasets':
                    need(x['name'].startswith(base+'-'))
                else:
                    need(x['name']==base and uint(x['generation'],1))
                    if k=='assessments-before':need(x['generation']==1)
    uids={slot:x['uid'] for slot,x in single('assessments-before').items()}
    need(single('deployments') and uids==pre['assessments'])
    STAGE='operator'
    op=single('operator')
    pid=op['pid'];uid=op['identity']
    need(uint(pid,2) and uint(op['starttime'],1) and op['sha256']==BINARY and uid==state['operator_identity'])
    need(uid.split(':')[1:]==[str(pid),str(op['starttime'])] and sha(uid.split(':')[0].encode())==identity['boot'])
    start,stop=lines(files['ids'])
    for pos,x in [('start',start),('end',stop)]:
        need(x['position']==pos and x['attempt']==name and all(x[k]==v for k,v in op.items()))
    m1,m2=by['metrics']
    lo,origin=bounds(m1);end,hi=bounds(m2)
    cut=origin+DURATION*S
    need(lo<=origin<cut<=end<=hi)
    need(bounds(by['prepared'][0])[1]<mono(start)<=bounds(by['operator'][0])[0]<=lo and
         hi<=mono(stop)<bounds(by['collector'][0])[0])
    before,after=(metrics(z['result'],uid,strategy) for z in (m1,m2))
    need(before['calls']<=after['calls'])
    if before['skipped'] is not None:
        need(after['skipped'] is not None and before['skipped']<=after['skipped'])
    STAGE='workloads'
    order=['deployments','rank-inventory','assessments-before','config-create','config-confirm','prepared','operator']
    p0,p1=bounds(by['prepared'][0]); need(p0<=bounds(by['deployments'][0])[0] and all(bounds(by[k][0])[1]<=bounds(by[j][0])[0] for k,j in zip(order[:4],order[1:5])) and bounds(by['config-confirm'][0])[1]<=p1<=bounds(by['operator'][0])[0] and all(by[k][0]['seq']<by[j][0]['seq'] for k,j in zip(order,order[1:])))
    ready=None;first_ready=None
    for obs in by['pods']:
        seen={}
        for pod in obs['result']:
            k=pod['slot']
            need(k in refs and k not in seen and pod['namespace']==ns and pod['campaign']==CAMPAIGN
                 and not pod['deletion'] and pod['ref']==refs[k])
            bind('pod',k,pod['uid'])
            seen[k]=None
            if len(pod['containers'])!=1 or pod['phase']!='Running':continue
            c=pod['containers'][0]
            if not(c['running'] and c['ready'] and c['imageID'] and c['id']):continue
            digest=c['imageID'].split('@')[-1].split('://')[-1]
            need(digest in plan['image_ids'][refs[k]] and c['restarts']==0 and pod['node'])
            rs=by['replicasets'][-1]['result'][k]
            need(pod['name'].startswith(rs['name']+'-'))
            seen[k]=(pod['uid'],pod['node'],c['id'],c['imageID'])
        if ready is not None:
            need(ready==seen)
        elif set(seen)==set(refs) and all(seen.values()):
            ready=seen
            first_ready=obs
    need(ready and len(set(pins.values()))==len(pins)==48 and len({v[2] for v in ready.values()})==12)
    need(bounds(first_ready)[1]<=bounds(by['assessments-before'][0])[0] and
         hi<=bounds(by['pods'][-1])[0]<=bounds(by['pods'][-1])[1]<=mono(stop))
    STAGE='assessments'
    calls=by['assessments']
    prechecks=[r for r in calls if r['seq']<m1['seq']]
    need(prechecks and calls[-1]['seq']>m2['seq'])
    if WARMUP:
        shift,=by['window-shift']
        need(shift['result']==WARMUP and bounds(shift)[1]-bounds(shift)[0]>=WARMUP*10**6)
        need(len(prechecks)>=2 and bounds(prechecks[-2])[1]<=bounds(shift)[0]<=bounds(shift)[1]<=bounds(prechecks[-1])[0])
        need(any(prechecks[-2]['seq']<z['seq']<shift['seq'] for z in by['pods']))
        need(len(prechecks[-2]['result'])==12 and all(o[3]==o[4]==1 and o[5]=='TRUSTED'
             and o[7] and o[8] for o in prechecks[-2]['result']))
    else:need(not by['window-shift'])
    need(all(x['seq']>m1['seq'] and x['seq']<m2['seq'] for x in by['revoke']))
    samples=calls[len(prechecks)-1:]
    need(bounds(samples[0])[1]<=lo and bounds(samples[-1])[0]>=hi)
    need(any(samples[0]['seq']<r['seq']<m1['seq'] for r in by['pods']))
    evidence={k:{} for k in refs}
    timeline={k:[] for k in refs}
    previous=mono(start)
    for obs in calls:
        a,b=bounds(obs)
        need(previous<=a<=b<=mono(stop))
        previous=b
        items=obs['result']
        need(len(items)==12 and {o[0]:o[1] for o in items}==uids)
        for k,_,rv,gen,observed,status,action,ts,checked,deletion in items:
            need(rv and gen==1 and not deletion)
            if obs['seq']<samples[0]['seq']:continue
            need(observed==1 and ts and checked and status in ('TRUSTED','REVOKED','DEGRADED','UNTRUSTED'))
            need(action in (None,'','audit'))
            if obs is samples[0]:need(status=='TRUSTED')
            evidence[k][utc(ts)//S]=status
            timeline[k].append((a,b,status,rv,obs['end']['utc_ns']))
    return dict(by=by,meta=fields,ids=ids,origin=origin,cut=cut,times=(lo,origin,end,hi),
                before=before,after=after,operator=op,samples=samples,evidence=evidence,
                timeline=timeline,uids=uids,ready=ready,prepared=bounds(by['prepared'][0])[1])

def reconcile(ctx,files,reads,refs):
    """Rebuild the increment populations and the five in-flight snapshots."""
    global STAGE
    STAGE='cost'
    t0,t1,t2,t3=ctx['times'];cut=ctx['cut']
    operations=lines(files['collector'])
    log,=ctx['by']['collector']
    need(log['result']==dict(sha256=sha(files['collector']),operations=len(operations)))
    seen=set()
    pid=str(ctx['operator']['pid'])
    index={}
    for x in operations:
        k=x['request_id'];rec=x['reconcile_id']
        need(re.fullmatch(pid+'-[1-9][0-9]*',rec) and re.fullmatch(rec+'-[1-9][0-9]*',k)
             and k not in seen and x['artifact_ref'] in refs.values())
        seen.add(k)
        need(x['strategy']==ctx['meta']['strategy'] and x['source_type']=='ControlledEvidence'
             and type(x['failed']) is bool)
        a,b,c,d=(x[h] for h in ('start_mono_ns','increment_mono_ns','increment_done_mono_ns','end_mono_ns'))
        need(all(uint(t,1) for t in (a,b,c,d,x['start_ns'],x['increment_ns'],x['end_ns'])))
        need(ctx['prepared']<=a<=b<=c<=d)
        if a<=t3:index[k]=x
    ops=sorted(index.values(),key=lambda x:x['increment_mono_ns'])
    matched=collections.defaultdict(list)
    for x in reads:
        rid=x['request_id'];m=mono(x['start'])
        if rid not in index and m>t3:continue
        op=index[rid]
        need(op['artifact_ref']==x['subject'] and op['increment_done_mono_ns']<=m<=op['end_mono_ns'])
        matched[rid].append(x)
    need(ops and all(op['failed'] or op['request_id'] in matched for op in ops))
    accepted=[r for group in matched.values() for r in group]
    delta=ctx['after']['calls']-ctx['before']['calls']
    def snapshot(lo,hi,n):
        count=0;over=[]
        for x in ops:
            if x['increment_done_mono_ns']<lo:count+=1
            elif x['increment_mono_ns']<=hi:over.append(x['request_id'])
        need(count<=n<=count+len(over))
        return dict(start_mono_ns=lo,end_mono_ns=hi,measured=n,
                    possible=[count,count+len(over)],overlapping_increments=over)
    def frame(stop):
        inbound=[r['request_id'] for r in accepted if t1<=r['start']['mono_ns']<stop]
        seen=set(inbound)
        sure=set();maybe=set();failed=0
        for x in ops:
            if x['increment_mono_ns']>=stop or x['increment_done_mono_ns']<t1:continue
            maybe.add(x['request_id'])
            if x['increment_mono_ns']>=t1 and x['increment_done_mono_ns']<stop:
                sure.add(x['request_id'])
                failed+=x['failed']
        n=len(inbound)
        return dict(start_mono_ns=t1,end_mono_ns=stop,duration_ns=stop-t1,
                    gets=n,get_completions=sum(t1<=r['end']['mono_ns']<stop for r in accepted),
                    distinct_request_ids=len(seen),additional_gets_same_id=n-len(seen),
                    source_errors=0,collector_failures=failed,increment_count_bounds=[len(sure),len(maybe)],
                    increment_without_arrival=sorted(sure-seen),arrival_without_increment=sorted(seen-maybe),
                    uncertain_increments=sorted(maybe-sure),counter_delta_minus_gets=delta-n,
                    get_cpm=60*S*n/(stop-t1))
    cuts=dict(begin_start=t0,begin_end=t1,nominal_end=cut,end_start=t2,end_end=t3)
    flight={k:dict(collector=[x['request_id'] for x in ops if x['start_mono_ns']<=t<x['end_mono_ns']],
                   source=sorted(r['event_id'] for r in accepted if r['start']['mono_ns']<=t<r['end']['mono_ns']))
            for k,t in cuts.items()}
    account=dict(initial=snapshot(t0,t1,ctx['before']['calls']),final=snapshot(t2,t3,ctx['after']['calls']),
            counter_delta=delta,nominal=frame(cut),between=frame(t2),in_flight=flight,
            tail_get_ids=sorted(x['request_id'] for x in accepted if cut<=x['start']['mono_ns']<t2),
            matched_operations=len(index),operator_lifetime_verified=True,
            clock='linux-CLOCK_MONOTONIC',endpoints='[start,end)')
    entry,=ctx['by']['accounting']
    STAGE='cost_match'
    need(exact(account,entry['result']))
    need(account['between']['gets']==account['nominal']['gets']+len(account['tail_get_ids']))
    return account,operations

def cost(account):
    def public(w):
        return {k:len(v) if type(v) is list and k!='increment_count_bounds' else v for k,v in w.items()
                if k not in ('start_mono_ns','end_mono_ns')}
    samples=[account[k] for k in ('initial','final')]
    return dict(nominal=public(account['nominal']),between=public(account['between']),
                counter_delta=account['counter_delta'],tail_gets=len(account['tail_get_ids']),
                scrapes=[dict(count=m['measured'],possible=m['possible'],duration_ns=m['end_mono_ns']-m['start_mono_ns'],
                              overlapping=len(m['overlapping_increments'])) for m in samples],
                operations=account['matched_operations'],
                in_flight={k:[len(v['collector']),len(v['source'])] for k,v in account['in_flight'].items()})

def join_puts(files,ctx,ops,reads):
    # A decision, a request, a successful PUT and a subsequent list observation
    # are distinct facts. An unlinked request never supplies a persistence time.
    global STAGE
    STAGE='status'
    status=lines(files['status']);transport=lines(files['transport'])
    need(sorted(x['sequence'] for x in transport)==list(range(1,len(transport)+1)))
    calls=collections.defaultdict(list);steps=collections.defaultdict(dict)
    for x in transport:
        need(type(x['failed']) is bool and uint(x['code']) and uint(x['start_clock_mono_ns'],1)
             and x['start_clock_mono_ns']<=x['headers_clock_mono_ns'])
        if x.get('reconcile_id'):calls[x['reconcile_id']].append(x)
    names={ATA_PREFIX+k:k for k in SLOTS}
    for st in status:
        # A foreign assessment is never joined to this arm, even if its digest is reused.
        need(st['name'] in names)
        if 'namespace' in st:need(st['namespace']==ctx['meta']['namespace'])
        rid=st['reconcile_id'];phase=st['phase'];slot=names[st['name']]
        need(st['uid']==ctx['uids'][slot] and st['resource_version'] and phase in ('request','response','decision'))
        need(re.fullmatch(str(ctx['operator']['pid'])+'-[1-9][0-9]*',rid) and phase not in steps[rid])
        need(type(st['failed']) is bool and uint(st['mono_ns'],1) and uint(st['utc_ns'],1))
        steps[rid][phase]=st
    hit=collections.defaultdict(list)
    get_ids={r['request_id'] for r in reads if r['record']['statement']['version']==2}
    with_read={o['reconcile_id']:o for o in ops if o['request_id'] in get_ids and not o['failed']}
    conflicts=0;unlinked=0;linked=0
    prefix='/apis/trust.trustgap.io/v1alpha1/namespaces/'+ctx['meta']['namespace']+'/artifacttrustassessments/'
    for x in transport:
        need(x['method'] in ('HEAD','GET','POST','PUT','PATCH','DELETE','OPTIONS'))
        if x['method'] in ('PUT','PATCH') and x['path'].split('?',1)[0].rstrip('/').endswith('/status'):
            st=steps.get(x.get('reconcile_id'),{}).get('request')
            need(st and x['path']==prefix+st['name']+'/status' and st['uid']==ctx['uids'][names[st['name']]])
    for rid,d in steps.items():
        a=d.get('request');b=d.get('response')
        if not (a and b):
            unlinked+=1
            continue
        need(all(a[k]==b[k] for k in ('uid','name','state','action')) and a['mono_ns']<=b['mono_ns'])
        puts=[x for x in calls[rid] if x['method']=='PUT' and x['path']==prefix+a['name']+'/status'
              and a['mono_ns']<=x['start_clock_mono_ns']<=x['headers_clock_mono_ns']<=b['mono_ns']]
        if len(puts)!=1:
            unlinked+=1
            continue
        p=puts[0]
        if p['code']==409:conflicts+=1
        if b['failed'] or p['failed'] or not 200<=p['code']<300 or a['resource_version']==b['resource_version']:
            unlinked+=1
            continue
        linked+=1
        decision=d.get('decision')
        if not (decision and b['state']=='REVOKED' and rid in with_read):continue
        op=with_read[rid]
        slot=names[b['name']]
        need(op['artifact_ref']==ctx['by']['plan'][0]['result']['refs'][slot])
        need(decision['uid']==a['uid'] and decision['state']==a['state'] and not decision['failed'] and
             op['end_mono_ns']<=decision['mono_ns']<=a['mono_ns'])
        hit[slot].append((p,b['resource_version']))
    return hit,dict(linked=linked,unlinked=unlinked,conflicts=conflicts,events=len(status),
                    transport=len(transport),
                    absent_fault_selector=sum(x['code']==404 and x['method']=='GET' and x['path'].endswith('/configmaps/trustgap-fault-injection') for x in transport),
                    http_failures=dict(collections.Counter(x['method']+'_'+str(x['code'])+'_'+next((k for k in ('replicasets','deployments','pods','configmaps','artifacttrustassessments','namespaces','secrets','events') if k in x['path'].split('/')),'other') for x in transport if x['failed'] or x['code']>=400)),http_errors=sum(x['failed'] or x['code']>=400 for x in transport))

def replay(files,state,plan,ctx,refs,reads,posts,account,hits):
    """Derive the entire historical arm row, then check it against the native receipt."""
    global STAGE
    STAGE='events'
    by=ctx['by'];origin=ctx['origin'];cut=ctx['cut']
    begin=by['metrics'][0]['end']
    revokes={a['result']['event']['slot']:a for a in by['revoke']}
    need(len(revokes)==len(by['revoke'])==12)
    slots={v:k for k,v in refs.items()}
    ordered=sorted(reads,key=lambda x:x['start']['mono_ns'])
    nominal=[];by_ref=collections.defaultdict(list)
    for r in ordered:
        ref=r['subject'];a,b=bounds(r)
        by_ref[ref].append(r)
        if origin<=a<cut:
            nominal.append(dict(slot=slots[ref],id=r['event_id'],request_id=r['request_id'],
                                at_s=(a-origin)/S,status='OK'))
    need(len(nominal)==account['nominal']['gets'])
    checks={};events=[];detail={}
    for e in plan['events']:
        slot=e['slot'];ref=refs[slot]
        post=posts[ref];left,right=bounds(post)
        issued=post['record']['statement']['issued_at']
        committed=post['record']['server_committed_at']
        req=revokes[slot]
        need(bounds(req)[0]<=left<=bounds(req)[1])
        need(exact(req['result'],dict(event=e,issued_at=issued,server_committed_at=committed)))
        # Signed issue and unsigned commit are UTC diagnostics. The primary
        # latency uses the two local monotonic POST endpoints, never UTC subtraction.
        wall=(utc(issued)-begin['utc_ns'])/S
        timeline=ctx['timeline'][slot]
        lower=origin;upper=None;seen_rv=None
        for a,b,status,rv,wall_end in timeline:
            if a>cut+S//2:break
            if status=='REVOKED':
                upper=b;seen_rv=rv
                break
            lower=a
        reads2=[];corroborated=[]
        for r in by_ref[ref]:
            rec=r['record']['statement']
            if rec['version']==2:reads2.append(r)
            # Match the historical, second-resolution status evidence rule,
            # including the controller's 200 ms completion allowance.
            first=r['start']['utc_ns']//S
            last=(r['end']['utc_ns']+200000000)//S
            need(0<=last-first<=650)
            if any(ctx['evidence'][slot].get(t)==rec['status'].upper() for t in range(first,last+1)):
                corroborated.append(r['end']['mono_ns'])
        previous=[t for t in corroborated if t<=origin]
        need(previous)
        edges=previous[-1:]+[t for t in corroborated if origin<t<cut]+[t for t in corroborated if t>=cut][:1]
        need(all(a<b for a,b in zip(edges,edges[1:])))
        values=[(t-origin)/S for t in edges]
        checks[slot]=values
        intervals=[b-a for a,b in zip(edges,edges[1:])]
        censor=max(0,min(cut,lower)-right)
        lower_s=upper_s=latency=None
        put_interval=utc_interval=None
        rv_match=False
        if upper is not None:
            need(reads2 and left<=upper<=cut+2*S and lower<=upper)
            lower_s=(lower-origin)/S;upper_s=(upper-origin)/S
            latency=[max(0,lower-right),upper-left]
            # Require the verified response to be temporally possible. A GET
            # that starts after the list completed cannot explain the status.
            need(reads2[0]['start']['mono_ns']<=upper)
            candidates=[(x,rv) for x,rv in hits[slot] if x['start_clock_mono_ns']<=upper]
            if len(candidates)==1:
                put,write_rv=candidates[0]
                rv_match=write_rv==seen_rv
                put_interval=[put['start_clock_mono_ns']-right,put['headers_clock_mono_ns']-left]
                utc_interval=[put['start_ns']-utc(issued),put['headers_ns']-utc(issued)]
        events.append(dict(slot=slot,event_id=e['event_id'],t0_s=wall,read_revoked=bool(reads2),
            displacement_s=wall-e['offset_ms']/1000,artifact_ref=ref,trusted_ready=True,
            signed_verified=True,version_initial=1,version_revoked=2,
            state_bounds_s=None if upper is None else [lower_s,upper_s],
            observed_through_end=True,accepted_s=values,t0_bounds_s=[(left-origin)/S,(right-origin)/S]))
        planned=origin+e['offset_ms']*10**6
        detail[slot]=dict(api_ns=latency,censor_lower_ns=censor if latency is None else None,
            get_v2=bool(reads2),schedule_ns=[left-planned,right-planned],
            publish_ns=utc(committed)-utc(issued),put_ns=put_interval,
            put_utc_ns=utc_interval,rv_equal=rv_match,intervals=intervals,right_missing=edges[-1]<cut)
    STAGE='native'
    delta=ctx['after']['calls']-ctx['before']['calls']
    op=ctx['operator']['identity']
    rate=len(nominal)*60/DURATION
    native=dict(ctx['meta'],duration_s=DURATION,complete=True,source_complete=True,
        operator_uid=op,operator_uid_end=op,calls_start=ctx['before']['calls'],calls_end=ctx['after']['calls'],
        skipped_start=ctx['before']['skipped'],skipped_end=ctx['after']['skipped'],requests=nominal,
        events=events,batches=0,retries=None,metrics_window_s=(ctx['times'][-1]-origin)/S,
        source_cpm=rate,delta_calls_minus_requests=delta-len(nominal),operator_identity_source='boot:pid:ticks',
        process_start_time_seconds=[ctx['before']['process'],ctx['after']['process']],accounting=account,checks=checks)
    actual,=lines(files['p5-arm'])
    need(set(actual)==set(native))
    for k in native:
        STAGE='native_'+k
        need(exact(actual[k],native[k]))
    STAGE='native'
    need(by['finished'][0]['result']==dict(source_cpm=rate))
    detected=sum(x['api_ns'] is not None for x in detail.values())
    need(state['events']==12 and state['detections']==detected and state['calls']==delta
         and state['requests']==len(nominal) and state['source_cpm']==rate)
    verify_analysis(native,state,plan)
    return detail,nominal

def by_class(detail,requests,strategy):
    # Only observations entirely on one side of a horizon are determinate.
    tau=tau_s(strategy)
    result={}
    for level in CLASSES:
        records=[v for k,v in detail.items() if SLOTS[k]==level]
        delays=[v['api_ns'] for v in records if v['api_ns'] is not None]
        n=sum(SLOTS[r['slot']]==level for r in requests)
        gaps=[t for v in records for t in v['intervals']]
        restricted=[[min(t,30*S) for t in d] for d in delays]
        # At 30 s, a right-censored observation with less follow-up cannot
        # supply a point value. Its feasible contribution is an interval.
        restricted += [[min(v['censor_lower_ns'],30*S),30*S] for v in records if v['api_ns'] is None]
        horizons={}
        for h in (5,10,20,30):
            yes=sum(d[1]<=h*S for d in delays)
            no=sum(d[0]>h*S for d in delays)+sum(
                v['api_ns'] is None and v['censor_lower_ns']>h*S for v in records)
            horizons[str(h)]={'by':yes,'later':no,'unknown':len(records)-yes-no}
        result[level]=dict(n=len(records),detected=len(delays),censored=len(records)-len(delays),
            mean_restricted_30s_ns=[mean(d[i] for d in restricted) for i in (0,1)],
            median_detected_ns=[median([d[i] for d in delays]) for i in (0,1)] if delays else None,
            tau_s=tau,gaps=len(gaps),right_missing=sum(v['right_missing'] for v in records),
            over_tau=sum(t>tau*S for t in gaps),over_20=sum(t>20*S for t in gaps),max_gap_ns=max(gaps,default=None),
            gets=n,share=n/len(requests) if requests else None,horizons=horizons)
    return result

def multi_clock(x):
    need(set(x)=={'lo_ns','utc_ns','hi_ns'} and all(uint(t,1) for t in x.values()))
    need(x['lo_ns']<=x['hi_ns'])
    return x['lo_ns'],x['hi_ns']

# HF timing and delay decomposition, instantiated for the two frozen P5 budgets.
# dd26: native audit schedules successful rechecks from dispatch start.
def periods_ns(strategy):
    need(BUDGET in (120,180) and strategy in ('Adaptive','PeriodicUniform'))
    tau=tau_s(strategy)*S
    if strategy=='PeriodicUniform':
        return dict.fromkeys(CLASSES,tau)
    return dict(High=tau//2,Medium=2*tau//3,Low=tau)

def _protocol_timing(rows,ops,reads,ctx,strategy,corrected):
    global STAGE
    STAGE='deadlines'
    need(strategy in ('Adaptive','PeriodicUniform'))
    tau=tau_s(strategy)*S
    periods=periods_ns(strategy)
    start,end,got={},{},{}
    for r in rows:
        k=r.get('request_id')
        if r['event']=='trg31_multi_dispatch':
            need(k not in start)
            start[k]=r
        if r['event']=='trg31_multi_end':
            need(k not in end)
            end[k]=r
        if r['event']=='trg31_multi_source':
            need(r['collector_id'] not in got)
            got[r['collector_id']]=k
    need(start and set(start)==set(end))
    need(all(k in got for k in [x['request_id'] for x in reads]))
    # Match exactly the two edge observations and the status condition of P5.
    groups=collections.defaultdict(list)
    for r in reads:
        k=got[r['request_id']]
        slot=list(SLOTS)[start[k]['slot']]
        first=r['start']['utc_ns']//S
        last=(r['end']['utc_ns']+200000000)//S
        need(0<=last-first<=650)
        if any(ctx['evidence'][slot].get(t)==r['record']['statement']['status'].upper()
               for t in range(first,last+1)):
            groups[slot].append((r['end']['mono_ns'],k))
    need(set(groups)==set(SLOTS))
    origin,cut=ctx['origin'],ctx['cut']
    by=collections.defaultdict(list)
    for slot,items in groups.items():
        level=SLOTS[slot]
        period=periods[level]
        v=sorted(items)
        before=[x for x in v if x[0]<=origin]
        need(before)
        edges=before[-1:]+[x for x in v if origin<x[0]<cut]+[x for x in v if x[0]>=cut][:1]
        for (t,k),(u,j) in zip(edges,edges[1:]):
            a,b=end[k],start[j]
            need(a['class']==b['class']==level and a['slot']==b['slot'] and u>t)
            anchor=a['start_ns'] if corrected else a['end_ns']
            linked=(a['due_ns']==b['due_ns'])
            normal=(a['result']=='ok' and a['source_calls']==1 and a['source_bad_http']==0)
            exact_due=(a['due_ns']-anchor==period)
            work=a['duration_ns']
            wait=b['wait_ns']
            # No UTC subtraction across machines. The residual is a measured
            # change of offset from dispatch to end-of-read, plus clock noise.
            residual=(u-t)-period-(0 if corrected else work)-wait
            by[level].append((u-t,work,wait,residual,linked,normal,exact_due))
    def summarize(v):
        need(v)
        match=[x for x in v if all(x[4:])]
        def stats(i):
            ns=[x[i] for x in match]
            return None if not ns else dict(min=min(ns),median=median(ns),max=max(ns),sum=sum(ns))
        return dict(n=len(v),over_tau=sum(x[0]>tau for x in v),matched=len(match),
                    due_reused=sum(x[4] for x in v),one_read=sum(x[5] for x in v),
                    expected_anchor=sum(x[6] for x in v),gap_ns=stats(0),processing_ns=stats(1),
                    wait_ns=stats(2),residual_ns=stats(3))
    return dict(anchor='start' if corrected else 'end',tau_ns=tau,periods_ns=periods,
                classes={level:summarize(v) for level,v in by.items()})

def timing(rows,ops,reads,ctx,strategy,corrected):
    out=_protocol_timing(rows,ops,reads,ctx,strategy,corrected)
    tau=out['tau_ns']
    starts={x['request_id']:x for x in rows if x['event']=='trg31_multi_dispatch'}
    ends={x['request_id']:x for x in rows if x['event']=='trg31_multi_end'}
    calls={x['collector_id']:x['request_id'] for x in rows if x['event']=='trg31_multi_source'}
    series=collections.defaultdict(list)
    by=collections.defaultdict(collections.Counter)
    def good(x):
        return x['source_calls']==1 and x['result']=='ok' and x['source_bad_http']==0
    for r in reads:
        k=calls[r['request_id']]
        a=starts[k]
        slot=list(SLOTS)[a['slot']]
        first=r['start']['utc_ns']//S
        last=(r['end']['utc_ns']+200000000)//S
        if not any(ctx['evidence'][slot].get(t)==r['record']['statement']['status'].upper()
                   for t in range(first,last+1)):
            by[SLOTS[slot]]['outside_corroboration_full_trace']+=1
            continue
        st=r['start']['mono_ns']
        en=r['end']['mono_ns']
        lo,hi=multi_clock(a['clock'])
        need(en>=st)
        series[slot].append((en,k,lo,hi,st))
    for slot,x in series.items():
        level=SLOTS[slot]
        period=out['periods_ns'][level]
        c=by[level]
        v=sorted(x)
        before=[a for a in v if a[0]<=ctx['origin']]
        after=[a for a in v if a[0]>=ctx['cut']]
        c['right_censored']+=int(not after)
        y=before[-1:]+[a for a in v if ctx['origin']<a[0]<ctx['cut']]+after[:1]
        for (t,k,lo,hi,st),(u,j,low,high,next_st) in zip(y,y[1:]):
            c['intervals']+=1
            if u-t<=tau:
                continue
            c['late']+=1
            a,b=ends[k],starts[j]
            anchor=a['start_ns'] if corrected else a['end_ns']
            if not (good(a) and good(ends[j]) and a['due_ns']==b['due_ns']
                    and a['due_ns']-anchor==period and starts[k]['attempt']==1 and b['attempt']==1):
                c['unmatched_late']+=1
                continue
            # Differences within each monotonic domain, never differences of epochs.
            before_get_low=(next_st-st)-(high-lo)
            before_get_high=(next_st-st)-(low-hi)
            delta_get=(u-next_st)-(t-st)
            work=0 if corrected else a['duration_ns']
            w=b['wait_ns']
            excess=u-t-tau
            c['matched_late']+=1
            c['excess_ns']+=excess
            c['period_minus_tau_ns']+=period-tau
            c['work_added_ns']+=work
            c['wait_ns']+=w
            c['delta_pre_get_lo_ns']+=before_get_low
            c['delta_pre_get_hi_ns']+=before_get_high
            c['delta_get_ns']+=delta_get
            c['dispatch_residual_lo_ns']+=excess-(period-tau)-work-w-delta_get-before_get_high
            c['dispatch_residual_hi_ns']+=excess-(period-tau)-work-w-delta_get-before_get_low
            c['late_with_other_ready']+=int(b['ready']>1)
            c['within_tau_without_wait']+=int(excess<=w)
    for level,x in out['classes'].items():
        c=by[level]
        need(c['intervals']==x['n'] and c['late']==x['over_tau'])
        need(c['matched_late']+c['unmatched_late']==c['late'])
        for key in ('matched_late','unmatched_late','late','outside_corroboration_full_trace','right_censored'):
            c[key]+=0
        x['late_breakdown']=dict(c)
    return out

def multi_audit(files,state,plan,ctx,refs,ops,reads):
    """Connect the native dispatch to its collector operation and signed source."""
    global STAGE
    STAGE='inventory'
    strategy=state['strategy']
    targets=[dict(namespace=state['namespace'],assessment=ATA_PREFIX+slot,workload='p5-'+slot,
                  image=refs[slot],criticality=SLOTS[slot],degradedSeconds=1080//BUDGET,untrustedSeconds=120)
             for slot in SLOTS]
    inventory=dict(version=1,mode='native',action='audit',strategy=strategy,
                   tauSeconds=tau_s(strategy),budgetPerMinute=BUDGET,
                   kubeQPS=20,kubeBurst=30,targets=targets)
    pin=sha(files['inventory'])
    need(pack(inventory)==files['inventory'] and pin==state['inventory_sha256'])
    rows=lines(files['multi_log'])
    counts={tag:0 for tag in ('start','dispatch','end','source','audit')}
    STAGE='scheduler'
    session=rows[0]['session']
    need(re.fullmatch('[a-f0-9]{32}',session))
    expected=dict(event='trg31_multi_start',clock=rows[0]['clock'],session=session,plan_sha256=pin,
                  targets=12,action='audit',backend='B',mode='native',strategy=strategy,concurrency=1,
                  budget_per_minute=BUDGET)
    need(exact(rows[0],expected))
    by_id={o['request_id']:o for o in ops}
    consumed=set();active=None;waiting=[];by_slot=collections.Counter()
    outcomes=collections.Counter();scheduled=set()
    last=ctx['prepared']; delivered=0
    earliest=ctx['times'][1]; cutoff=ctx['cut']
    for i,x in enumerate(rows):
        tag=x['event'].removeprefix('trg31_multi_')
        need(tag in counts and x['event']=='trg31_multi_'+tag)
        counts[tag]+=1
        left,right=multi_clock(x['clock'])
        need(last<=left<=right<=state['ended'][0])
        last=right
        if tag=='start':
            need(i==0)
            continue
        slot=x['slot']
        need(uint(slot) and slot<12)
        subject=targets[slot]
        if tag=='dispatch':
            need(active is None and x['session']==session and x['class']==subject['criticality'])
            need(x['request_id']==f"{session}-{slot:02d}-{counts['dispatch']}")
            need(uint(x['wait_ns']) and uint(x['attempt']) and uint(x['ready']) and x['inflight']==1)
            scheduled.add(slot)
            active=x;calls=bad=0
            if earliest<=left<cutoff: waiting.append(x['wait_ns'])
            continue
        need(active is not None and slot==active['slot'])
        if tag=='audit':
            need(type(x['type']) is str and type(x['reason']) is str)
            continue
        need(active['request_id']==x['request_id'])
        if tag=='source':
            rid=x['collector_id']
            need(rid in by_id and rid not in consumed)
            op=by_id[rid]; consumed.add(rid)
            need(op['artifact_ref']==subject['image'])
            a,b=multi_clock(x['increment'])
            c,d=multi_clock(x['start'])
            e,f=multi_clock(x['end_headers'])
            need(op['increment_done_mono_ns']<=a<=b<=c<=d<=e<=f<=left<=right<=op['end_mono_ns'])
            need(type(x['transport_ok']) is bool and uint(x['code']))
            by_slot[slot]+=1
            need(x['call']==by_slot[slot])
            calls+=1
            bad+=int(not x['transport_ok'] or x['code']!=200)
            delivered+=int(earliest<=c<cutoff)
        else:
            need(tag=='end' and x['session']==session and x['class']==subject['criticality'])
            need(x['start_ns']==active['start_ns'] and x['attempt']==active['attempt']
                 and x['source_calls']==calls and x['source_bad_http']==bad and uint(x['duration_ns']))
            need(x['result'] in ('ok','409','429','503','404','timeout','cancelled','rejected'))
            outcomes[x['result']]+=1
            active=None
    need(active is None and len(scheduled)==12 and exact(counts,state['multi_counts']))
    need(all(o['failed'] or rid in consumed for rid,o in by_id.items()))
    need(all(x['request_id'] in consumed for x in reads))
    return dict(backend='B',mode='native',action='audit',inventory_sha256=pin,
                timing=timing(rows,ops,reads,ctx,strategy,True),
                records=counts,dispatch_results=dict(outcomes),bound_collectors=len(consumed),
                starts_in_window=delivered,dispatches_in_window=len(waiting),
                wait_median_ns=median(waiting) if waiting else None,max_wait_ns=max(waiting,default=None))


def verify_analysis(native,state,plan):
    """Rebuild the registered per-arm reduction, including missing right edges."""
    global STAGE
    STAGE='arm_analysis'
    strategy=state['strategy']
    tau=tau_s(strategy)
    classes={c:[] for c in CLASSES}
    total=collections.Counter(SLOTS[x['slot']] for x in native['requests'])
    subjects={}; n=len(native['requests'])
    horizons=(5,10,20,30)
    for planned,e in zip(plan['events'],native['events']):
        slot=e['slot']
        need(slot==planned['slot'])
        subjects[slot]=e['artifact_ref']
        lo,hi=e['t0_bounds_s']
        need(0<=lo<=hi<=DURATION-30)
        st=e['state_bounds_s']
        if st is None:
            l=u=DURATION-hi
        else:
            need(0<=st[0]<=st[1] and lo<=st[1]<=DURATION+2)
            l,u=max(0,st[0]-hi),st[1]-lo
        limits={str(h):('yes' if st is not None and u<=h else
                          'no' if st is None or l>h else 'unknown') for h in horizons}
        checks=e['accepted_s']
        gaps=[b-a for a,b in zip(checks,checks[1:])]
        tail=checks[-1]<DURATION
        if tail:gaps.append(DURATION-checks[-1])
        need(gaps and min(gaps)>0)
        classes[SLOTS[slot]].append(dict(slot=slot,delay_bounds_s=[l,u] if st is not None else None,
            schedule_error_s=[t-planned['offset_ms']/1000 for t in (lo,hi)],tau_s=tau,gaps=len(gaps),
            over_tau=sum(g>tau for g in gaps),max_gap_s=max(gaps),last_gap_lower_bound=tail,
            over_20=sum(g>20 for g in gaps),detected=st is not None,at=limits,restricted_s=[min(l,30),min(u,30)]))
    summary={}
    for c,group in classes.items():
        need(len(group)==4)
        summary[c]=dict(records=group,censored=sum(not r['detected'] for r in group),
            source_requests=total[c],share=total[c]/n if n else None,gaps=sum(r['gaps'] for r in group),
            over_tau=sum(r['over_tau'] for r in group),over_20=sum(r['over_20'] for r in group),
            max_gap_s=max(r['max_gap_s'] for r in group),
            mean_restricted_s=[mean(r['restricted_s'][i] for r in group) for i in (0,1)],
            horizons={str(h):{k:sum(r['at'][str(h)]==k for r in group) for k in ('yes','no','unknown')}
                      for h in horizons})
    delta=native['calls_end']-native['calls_start']
    skipped=None if None in (native['skipped_end'],native['skipped_start']) else native['skipped_end']-native['skipped_start']
    expected=dict(pair_id=PAIR,attempt_id=state['attempt'],budget_cpm=BUDGET,strategy=strategy,
                  subjects=subjects,classes=summary,collector_calls=delta,calls_cpm=delta*60/DURATION,
                  skipped=skipped,requests=n,source_cpm=n*60/DURATION,source_errors=0,retries=None,
                  batches=0,discrepant_calls=delta-n)
    need(exact(state['analysis'],expected))


def arm_audit(files,state,plan,refs,identity):
    ctx=main_log(files,plan,state,refs,identity)
    posts,reads,engine=source(files,refs,state,ctx['meta']['host'],ctx['ids'],(ctx['origin'],ctx['cut']))
    account,ops=reconcile(ctx,files,reads,refs)
    multi=multi_audit(files,state,plan,ctx,refs,ops,reads)
    hits,links=join_puts(files,ctx,ops,reads)
    detail,requests=replay(files,state,plan,ctx,refs,reads,posts,account,hits)
    detected=sum(v['api_ns'] is not None for v in detail.values())
    def disjoint(x,y):
        return x[0]>y[1] or y[0]>x[1]
    starts=[r['start']['mono_ns'] for r in ctx['samples']]
    skipped=[ctx[k]['skipped'] for k in ('before','after')]
    links.update(unique_revoked=sum(v['put_ns'] is not None for v in detail.values()),
        api_rv_equal=sum(v['rv_equal'] for v in detail.values()),
        put_api_disjoint=sum(disjoint(v['api_ns'],v['put_ns']) for v in detail.values() if v['put_ns']),
        utc_api_disjoint=sum(disjoint(v['api_ns'],v['put_utc_ns']) for v in detail.values() if v['put_utc_ns']))
    public=dict(verified=True,measurement='ok' if detected==12 else 'censored',
        same_process=True,process_start_changed=ctx['before']['process']!=ctx['after']['process'],
        signatures=24,verifier=engine,publications=12,detections=detected,censored=12-detected,
        max_sample_gap_ns=max(b-a for a,b in zip(starts,starts[1:])),samples=len(starts),
        reads=len(reads),skipped=None if None in skipped else skipped[1]-skipped[0],
        costs=cost(account),status_links=links,multi=multi,classes=by_class(detail,requests,state['strategy']),
        events={k:{field:t for field,t in v.items() if field not in ('intervals','right_missing')}
                for k,v in detail.items()})
    # The independent scheduler and the signed-read replay must agree on
    # the same interval sample. No artificial interval up to the cutoff.
    timing_out=multi['timing']
    need(timing_out['anchor']=='start' and set(timing_out['classes'])==set(CLASSES))
    for level,x in public['classes'].items():
        y=timing_out['classes'][level]
        need(x['tau_s']*S==timing_out['tau_ns'] and x['gaps']==y['n'] and
             x['over_tau']==y['over_tau'] and x['right_missing']==y['late_breakdown']['right_censored'])
    return public,ctx

def partial_proof(files,refs):
    if not files.get('evidence_log'):return False
    first=decode(files['evidence_log'].splitlines()[0])
    need(first['statement']['version']==1)
    signed(first,files['public'],refs.values())
    return True

def ratio(a,b):
    return 2*abs(a-b)/(a+b) if a+b else None

SESSION_KEYS=set()
SESSION_ATA=set()
SESSION_PROCESSES=set()
SESSION_ID=None
SESSION_END=0
def check_session(op):
    global BATCH,SESSION_ID,STAGE
    STAGE='session'
    batch=op['batch']
    t=triple(batch['anchor'])
    need(exact(batch,dict(first=FIRST,last=LAST,until=UNTIL,anchor=t,previous_sha256=PRIOR)))
    need(exact(op['predecessor'],LINK) and t[1]+600*S<=utc(UNTIL))
    start=triple(op['started'])
    need(start[0]>=t[2] and start[0]>SESSION_END and start[1]<utc(UNTIL))
    if BATCH is None:
        need(RANK==FIRST)
        BATCH=batch
        SESSION_ID=op['identity']
        need(SESSION_ID['uid'] not in PRIOR_PODS)
    need(exact(BATCH,batch) and exact(op['identity'],SESSION_ID))

PRIOR_PODS=set()

def previous(rank,pin,verify_arms):
    """Check dual summaries; only the direct predecessor needs separate arm receipts."""
    global STAGE
    prefix=f'hc/r{rank:02d}'
    raw=storage(prefix,'result.json')
    need(sha(raw)==pin)
    r=decode(raw)
    opening=storage(prefix,'opening.json')
    need(sha(opening)==r['opening_sha256'])
    o=decode(opening)
    pair=QUEUE[rank-1]
    expected=[('hc'+('a' if s=='Adaptive' else 'u')+f'{rank:02d}',s,
               'trg31-hc-'+('a' if s=='Adaptive' else 'u')) for s in pair['order']]
    STAGE='previous'
    for row,kind in ((r,'result'),(o,'opening')):
        need(row['schema']==f'trg.aks.hc.{kind}/1' and row['campaign']==CAMPAIGN and
             row['rank']==rank and row['version']==VERSION and row['pair_id']==pair['pair_id'] and
             row['started']==r['started'] and [(a['attempt'],a['strategy'],a['namespace'])
                                             for a in row['attempts']]==expected)
    need(exact(o['batch'],r['batch']) and exact(o['predecessor'],r['predecessor']))
    need(all(x['phase']=='not_started' and x['attempted'] is False
             and x['completed'] is False for x in o['attempts']))
    need(hex64(r['predecessor']['sha256']) and
         exact(r['predecessor'],linkage(rank-1,r['predecessor']['sha256'])))
    if rank==4:
        # The old pilot is valid only for the fixed, double-read HC anchor.
        need(prefix=='hc/r04' and pin==LEGACY_PIN and o['revision']==LEGACY_REVISION)
        need(r['pair_id']=='p5v3-120-26' and r['batch']['first']==2 and r['batch']['last']==4)
        need(r['batch']['previous_sha256']=='7a8b08dac5c7984dffa598dcbb3af992f84b97e670fc3d20051df46a5439811a')
    else:
        need(rank>=5 and o['revision']==REVISION)
    need(set(o['identity'])=={'boot','time_ns','uid'} and all(hex64(h) for h in o['identity'].values()))
    need(triple(r['started'])[2]<triple(r['ended'])[0])
    need(r['completed'] is True and r['phase']=='close' and not r.get('error'))
    need(r['scientific_verdict'] is None and r['clock_samples']>=481 and uint(r['span_ns']) and r['span_ns']<=5000000)
    for a in r['attempts']:
        need(a['completed'] is True and a['attempted'] is True and a['measurement_started'] is True and
             a['archive_verified'] is True and a['phase']=='acquired' and a['events']==12 and
             not a['absent'] and not a.get('error') and
             a['arm_sha256']==a['files']['raw/'+a['attempt']+'/p5-arm.jsonl']['sha256'])
        need(hex64(a['key_sha256']) and a['key_sha256'] not in SESSION_KEYS)
        SESSION_KEYS.add(a['key_sha256'])
        need(a['operator_identity'] and a['operator_identity'] not in SESSION_PROCESSES)
        SESSION_PROCESSES.add(a['operator_identity'])
        if verify_arms:
            arm=storage(prefix,a['attempt']+'/result.json')
            need(sha(arm)==a['result_sha256'])
            need(exact(decode(arm),{k:v for k,v in a.items() if k!='result_sha256'}))
    return r,o['identity']

def linkage(rank,pin):
    return dict(prefix=f'hc/r{rank:02d}',rank=rank,sha256=pin,disposition='acquired')

def bootstrap():
    # Start with the requested preceding result, work back to the fixed guard seed.
    # Check batches, not inter-Pod monotonic durations. Every lot has its own Pod.
    global STAGE
    pin=PRIOR
    boundary=SESSION_FIRST-1
    for rank in range(FIRST-1,boundary-1,-1):
        r,identity=previous(rank,pin,rank==FIRST-1)
        STAGE='link'
        if rank==boundary:
            need(pin==SESSION_SEED and r['batch']['last']==boundary)
            need(identity['uid'] not in PRIOR_PODS)
            PRIOR_PODS.add(identity['uid'])
            break
        b=r['batch']
        a=triple(b['anchor'])
        first=rank-(rank-SESSION_FIRST)%3
        last=min(first+2,SESSION_LAST)
        need(exact(b,dict(first=first,last=last,until=UNTIL,anchor=a,previous_sha256=b['previous_sha256'])))
        need(600*S<=utc(UNTIL)-a[1] and a[2]<=r['started'][0] and r['ended'][1]<=utc(UNTIL)
             and r['ended'][2]<=a[0]+min(1920*S,utc(UNTIL)-a[1]))
        if rank==last:
            need(identity['uid'] not in PRIOR_PODS)
            PRIOR_PODS.add(identity['uid'])
            batch,owner=b,identity
        else:
            need(exact(batch,b) and exact(owner,identity) and r['ended'][2]<next_start)
        next_start=r['started'][0]
        pin=r['predecessor']['sha256']
        need(hex64(pin) and exact(r['predecessor'],linkage(rank-1,pin)))
        if rank==first:need(pin==b['previous_sha256'])
    return linkage(FIRST-1,PRIOR)

def audit():
    global STAGE,SESSION_END
    opening=read('opening.json',True)
    result=read('result.json',True)
    STAGE='manifest'
    if opening is None:
        need(result is None)
        return dict(rank=RANK,opening=0,result=0,verdict='NO_RECEIPTS',copies_checked=2)
    op=decode(opening)
    initial=[dict(attempt=n,strategy=s,namespace=ns,phase='not_started',attempted=False,completed=False)
             for n,s,ns in RUNS]
    need(re.fullmatch('[a-f0-9]{40}',REVISION) and op['revision']==REVISION)
    need(set(PINS)=={'operator_sha256','runner_sha256','dual_sha256','lineage_sha256','modules'})
    need(op['version']==VERSION and op['rank']==RANK and op['pair_id']==PAIR)
    check_session(op)
    need(op['schema']=='trg.aks.hc.opening/1' and op['campaign']==CAMPAIGN and exact(op['attempts'],initial))
    identity=op['identity']
    need(set(identity)=={'boot','time_ns','uid'} and all(hex64(v) for v in identity.values()))
    out=dict(campaign=CAMPAIGN,revision=REVISION,opening_sha=sha(opening),copies=2,protocol=VERSION,
             rank=RANK,previous=LINK['sha256'],
             stratum='hg-start-anchored',pair=PAIR,nominal_s=DURATION,budget_cpm=BUDGET,pilot=False,main_series=True,warmup_ms=WARMUP,
             budget_equivalence='NOT_ESTABLISHED',scientific_verdict=None,verdict='INCONCLUSIVE',arms=[])
    if result is None:
        out.update(result=0)
        return out
    r=decode(result)
    need(r['version']==VERSION and r['rank']==RANK and r['pair_id']==PAIR)
    need(exact(r['batch'],BATCH) and exact(r['predecessor'],LINK))
    need(r['schema']=='trg.aks.hc.result/1' and r['campaign']==CAMPAIGN and
         r['opening_sha256']==sha(opening) and r['started']==op['started'] and r['scientific_verdict'] is None)
    need(len(r['attempts'])==2 and type(r['completed']) is bool and triple(r['started'])[2]<triple(r['ended'])[0])
    SESSION_END=r['ended'][2]
    if r['completed']:
        t=BATCH['anchor']
        need(SESSION_END<=t[0]+min(1920*S,utc(UNTIL)-t[1]) and r['ended'][1]<=utc(UNTIL))
    out.update(sha=sha(result),complete=r['completed'])
    pre=None;full=None;pre_sha=None
    if 'pre_sha256' in r:
        pre_sha=r['pre_sha256']
        pre=clock(receipt('clock-pre.json',pre_sha),identity)
        need(len(pre)==481 and pre[0][0]>=r['started'][2])
    if 'clock_sha256' in r:
        proof=receipt('clock.json',r['clock_sha256'])
        need(proof['count']==r['clock_samples'] and proof['span_ns']==r['span_ns'])
        out.update(clock_samples=proof['count'],span_ns=proof['span_ns'])
        if r['completed'] or (pre and proof['error'] is None):
            full=clock(proof,identity,pre)
            need(full[-1][2]<=r['ended'][0])
    if r['completed']:
        need(pre and full and r['phase']=='close' and not r.get('error'))
    previous_sha=None
    previous_end=None
    keys=set();processes=set();subjects=set()
    registry=None
    for i,info in enumerate(RUNS):
        STAGE='attempt'
        name,strategy,ns=info
        state=r['attempts'][i]
        need((state['attempt'],state['strategy'],state['namespace'])==info)
        need(type(state['completed']) is bool)
        item=dict(attempt=name,strategy=strategy,complete=state['completed'],verified=False,
                  first_proof_verified=False,measurement='not_started')
        out['arms'].append(item)
        if state['phase']=='not_started':
            need(not r['completed'] and exact(initial[i],state))
            continue
        need(pre and (not i or (previous_sha and r['attempts'][0]['completed'])))
        need((previous_end or pre[-1][2])<=triple(state['started'])[0]<=state['started'][2]<=r['ended'][0])
        item.update(measurement='incomplete')
        if not state['completed']:
            for k in ('phase','acquisition_phase','error'):
                x=state.get(k)
                if isinstance(x,str) and re.fullmatch('[a-zA-Z0-9_]{1,96}',x):item[k]=x
        if 'result_sha256' not in state:
            need(not r['completed'])
            item.update(measurement='unsealed')
            continue
        pin=state['result_sha256']
        need(exact(receipt(name+'/result.json',pin),{k:v for k,v in state.items() if k!='result_sha256'}))
        item['result_sha']=pin
        previous_end=triple(state['ended'])[2]
        need(state['started'][2]<state['ended'][0] and previous_end<=r['ended'][0])
        if 'plan_sha256' not in state:
            need(not r['completed'] and not state['completed'])
            continue
        plan=receipt(name+'/plan.json',state['plan_sha256'])
        refs=validate_plan(plan,info,sha(opening),pre_sha,previous_sha)
        need(state['unit']==plan['unit'] and state['version_source']==plan['version_source'])
        item.update(unit=state['unit'],version_source=plan['version_source'],
                    source_position=plan['lineage']['position_source'],
                    queue_position=plan['lineage']['queue_position'])
        if i:need(registry==plan['registry'])
        registry=plan['registry']
        previous_sha=pin
        if not state['archive_verified']:
            need(not r['completed'] and not state['completed'])
            continue
        files=archive(state)
        item.update(archive_sha=state['compressed_sha256'],files=len(files),parts=len(state['parts']))
        if not state['completed']:
            need(not r['completed'])
            item.update(first_proof_verified=partial_proof(files,refs))
            if state['attempted'] is not None:need(item['first_proof_verified'] is state['attempted'])
            continue
        need(state['attempted'] is True and state['measurement_started'] is True and not state.get('error'))
        need(state['phase']=='acquired' and state['acquisition_phase']=='clock'
             and state['operator_exit']==0 and not state.get('forced_stop') and not state.get('unexpected_exit'))
        proof=decode(files['clock'])
        prefix=clock(proof,identity,pre)
        need(len(prefix)==state['clock_samples'] and prefix[-1][2]<=state['ended'][0])
        if full:need(prefix==full[:len(prefix)])
        need(state['key_sha256'] not in keys and state['operator_identity'] not in processes)
        keys.add(state['key_sha256']);processes.add(state['operator_identity'])
        public,ctx=arm_audit(files,state,plan,refs,identity)
        need(state['started'][2]<=ctx['times'][0] and ctx['times'][3]<=prefix[-1][0])
        need(state['key_sha256'] not in SESSION_KEYS and state['operator_identity'] not in SESSION_PROCESSES)
        need(len(set(ctx['uids'].values()))==12 and not SESSION_ATA.intersection(ctx['uids'].values()))
        SESSION_KEYS.add(state['key_sha256'])
        SESSION_PROCESSES.add(state['operator_identity'])
        SESSION_ATA.update(ctx['uids'].values())
        local=set(ctx['uids'].values())|{v[0] for v in ctx['ready'].values()}
        need(not local.intersection(subjects))
        subjects.update(local)
        item.update(public,first_proof_verified=True)
        if not full:item.update(verified=False,measurement='global_clock_unverified')
    out.update(attempts_with_proof=sum(a['first_proof_verified'] for a in out['arms']),
               verified_arms=sum(a['verified'] for a in out['arms']))
    if not r['completed']:
        safe=lambda v:v if isinstance(v,str) and re.fullmatch('[A-Za-z0-9_]{1,96}',v) else 'unknown'
        out.update(stage=safe(r.get('phase')),reason=safe(r.get('error')))
        return out
    need(full[-1][0]>=previous_end and out['verified_arms']==2)
    arms={item['strategy']:item for item in out['arms']}
    a,u=arms['Adaptive'],arms['PeriodicUniform']
    out.update(verdict='VERIFIED',censored=u['censored']+a['censored'],events=24,
               measurement='censored' if u['censored']+a['censored'] else 'ok',
               relative_calls_cpm=ratio(u['costs']['counter_delta'],a['costs']['counter_delta']),
               relative_get_cpm={k:ratio(u['costs'][k]['get_cpm'],a['costs'][k]['get_cpm'])
                                 for k in ('nominal','between')})
    return out


def safe_line(obj, stores):
    # No raw traces or exception messages. Validate both the normal reader's
    # aggregate and the timing module output before emitting any line.
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    need(len(text) <= 384*1024 and all(s.lower() not in text.lower() for s in stores))
    need(not re.search(r'://|/subscriptions|\.azure(?:cr)?\.|\.windows\.net|bearer |authorization|'
                          r'private.key|client.secret|access.key|signing_key|pod_uid|[?&]sig=|'
                          r'\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b|'
                          r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', text, re.I))
    return text


try:
    need(5<=SESSION_FIRST<=FIRST<=LAST<=SESSION_LAST<=60 and SESSION_LAST-SESSION_FIRST<15)
    need((SESSION_FIRST-5)%3==0 and (FIRST-5)%3==0 and LAST==min(FIRST+2,60))
    need(SESSION_LAST==60 or (SESSION_LAST-4)%3==0)
    need(all(hex64(h) and h!='0'*64 for h in (PRIOR,SESSION_SEED)))
    need(REVISION=='daa394cef165d4a6845ca2fd52baa6865ac00919')
    need(re.fullmatch(r'[0-9]{1,64}',GUARD_VERSION))
    need(re.fullmatch(r'sha256:[a-f0-9]{64}',DRIVER))
    if SESSION_FIRST==5:need(SESSION_SEED==LEGACY_PIN)
    need(exact(MODULES,UNCHANGED))
    need(BINARY=='2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7')
    need(RUNNER=='d45c04e285676abda4b96df70e61d54584b790d9a620f428c1e29343c2496246')
    need(DUAL=='6e65d10b093ea7707bf91f57edc617524e813485bdb763b7a30af06b97e0bff4')
    need(PINS['lineage_sha256']=='8197bdea2f7aa38ca70995829203d70a5bddf313c8ef20df555b29498779bdae')
    need(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ',UNTIL) and utc(UNTIL)>0)
    need(re.fullmatch('[a-f0-9]{40}',REVISION))
    QUEUE=main_queue()
    select_rank(FIRST)
    BLOB=msi("https://storage.azure.com/")
    LINK=bootstrap()
    reviews=[]
    for rank in range(FIRST,LAST+1):
        select_rank(rank)
        entry=audit()
        reviews.append(entry)
        print("Q1REVIEW",safe_line(entry,STORES))
        if entry['verdict']!='VERIFIED':
            for n in range(rank+1,LAST+1):
                for name in ('opening.json','result.json'):
                    need(storage(f'hc/r{n:02d}',name,True) is None)
            break
        LINK=dict(prefix=PREFIX,rank=rank,sha256=entry['sha'],disposition='acquired')
    complete=[r['rank'] for r in reviews if r['verdict']=='VERIFIED']
    out=dict(first=FIRST,last=LAST,until=UNTIL,previous=PRIOR,verified_ranks=complete,
             session_first=SESSION_FIRST,session_last=SESSION_LAST,session_seed=SESSION_SEED,
             prior_ranks_checked=FIRST-SESSION_FIRST+1,guard_version=GUARD_VERSION,
             stratum='hg-start-anchored',revision=REVISION,driver_digest=DRIVER,operator_sha256=BINARY,
             verified_arms=sum(r.get('verified_arms',0) for r in reviews),
             attempts_with_proof=sum(r.get('attempts_with_proof',0) for r in reviews),
             rank_receipts=sum('sha' in r for r in reviews),
             opened_ranks=[r['rank'] for r in reviews if 'opening_sha' in r],
             verdict='VERIFIED' if len(complete)==LAST+1-FIRST else 'INCOMPLETE',
             budget_equivalence='NOT_ESTABLISHED',scientific_verdict=None)
    print("HC_SUMMARY",safe_line(out,STORES))
except Exception as exc:
    import traceback
    print("Q1ERROR",RANK,STAGE,type(exc).__name__,traceback.extract_tb(exc.__traceback__)[-2 if type(exc)==ValueError and len(traceback.extract_tb(exc.__traceback__))>1 else -1].lineno)
    raise RuntimeError(STAGE) from None
