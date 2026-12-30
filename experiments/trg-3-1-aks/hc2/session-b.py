"""Azure Automation, first HC batch after the sealed H31 pair.

Start once. Work is bounded by the fixed UTC limit, the first observed
readiness, and an independent 15 minute lease. Only a new, consecutive,
fully verified pair renews that lease. No retries of measurements. No
interpretation of scientific outcomes in this technical stop controller.
"""
import random, zlib
import base64, datetime as dt, email.utils, hashlib, json, os, re, time, urllib.error, urllib.request
C=json.loads(base64.b64decode("__ARM_BINDINGS__"))
T=C['target']
W=C['guard']
K=T+'/providers/Microsoft.KubernetesConfiguration'
AK='2026-03-01'
LA='2019-05-01'
FC='2025-04-01'
EX='2025-03-01'
FIRST=C['first']
LAST=C['last']
PREVIOUS=C['previous']
H31=C['h31']
H31_REV='2804b082d4c4b62751364893ca5f8816602b9efb'
H31_DRIVER='sha256:7d4183221df485ab665db7c2639910dd1e90fc9c66e7a442d327c0bc86fe5b3d'
H31_BUNDLE='sha256:97122cba9774a4fe7c94c25b688db6a899acb27dd4663b24cedf771b1c03df7f'
START=C['start']
LIMIT=C['limit']
REV=C['request']['properties']['kustomizations']['collector']['postBuild']['substitute']['REVISION']
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):raise ValueError("redirect")
opener=urllib.request.build_opener(NoRedirect)
now=time.time
cutoff=lease=None
advanced=False
def ready(seen):
    global lease
    cap(seen+1920)
    if not advanced:
        mono=time.monotonic()+seen+900-now()
        lease=(seen+900,mono) if lease is None else (min(lease[0],seen+900),min(lease[1],mono))
def renew(sealed_at):
    global advanced,lease
    check(lease is not None and remaining()>0,'proof_too_late')
    # The lease begins at the later storage commitment, not poll or readback time.
    at=min(sealed_at,now())
    check(stamp(START)<=at and at+900>now(),'stale_seal')
    advanced=True
    lease=at+900,time.monotonic()+at+900-now()
def remaining():
    if cutoff is None:return 12
    left=min(cutoff[0]-now(),cutoff[1]-time.monotonic())
    if lease is not None:
        left=min(left,lease[0]-now(),lease[1]-time.monotonic())
    check(left>0,'deadline')
    return left
def cap(utc):
    global cutoff
    expiry=time.monotonic()+utc-now()
    if cutoff is not None:
        utc=min(utc,cutoff[0])
        expiry=min(expiry,cutoff[1])
    cutoff=utc,expiry
def pause(seconds):
    time.sleep(min(seconds,remaining()) if cutoff is not None else seconds)
def stamp(x):
    return int(dt.datetime.strptime(x[:19],'%Y-%m-%dT%H:%M:%S').replace(tzinfo=dt.timezone.utc).timestamp())
def check(ok,why):
    if not ok:raise ValueError(why)
def emit(step,**fields):
    print("TRGQ "+json.dumps(dict(at=int(now()),step=step,**fields),sort_keys=True,separators=(',',':')),flush=True)
def request(url,method,headers,payload=None,limit=4194304):
    req=urllib.request.Request(url,method=method,headers=headers,data=payload)
    try:
        with opener.open(req,timeout=min(12,remaining())) as res:
            b=res.read(limit+1)
            check(len(b)<=limit,'bound')
            return res.status,res.headers,b
    except urllib.error.HTTPError as ex:
        return ex.code,ex.headers,b''
def token(resource):
    url=os.getenv("IDENTITY_ENDPOINT")+"?resource="+resource
    h={"X-IDENTITY-HEADER":os.environ["IDENTITY_HEADER"],"Metadata":"True"}
    n,_,b=request(url,'GET',h)
    check(n==200,'identity')
    return "Bearer "+json.loads(b)["access_token"]
def arm(path,api=AK,method='GET',body=None):
    check(path in (T,W) or path.startswith((T+'/',W+'/')),'scope')
    check('..' not in path and '?' not in path,'path')
    check(method=='GET' or (method=='POST' and path in (T+'/start',T+'/stop')) or (method=='PUT' and path in (K+'/fluxConfigurations/trg31-hc-read',K+'/fluxConfigurations/trg31-hc-u',K+'/fluxConfigurations/trg31-hc-a',)),'verb')
    url='https://management.azure.com'+path+'?api-version='+api
    headers={'Authorization':ARM,'Content-Type':'application/json'}
    if method=='PUT' and path in (K+'/fluxConfigurations/trg31-hc-read',K+'/fluxConfigurations/trg31-hc-u',K+'/fluxConfigurations/trg31-hc-a'):headers['If-None-Match']='*'
    for i in range(3 if method=='GET' else 1):
        try:
            n,_,b=request(url,method,headers,json.dumps(body).encode() if body is not None else (b'' if method=='POST' else None))
            if n in (200,201,202,204):
                if method!='GET':return n
                return json.loads(b)
            if method!='GET' or n not in (408,429,500,502,503,504):raise ValueError('ARM_'+str(n))
        except (urllib.error.URLError,TimeoutError):
            if method!='GET':raise
        pause(2**i)
    raise ValueError('ARM_transport')
def items(path,api):
    raw=arm(path,api)
    result=list(raw['value'])
    for _ in range(4):
        page=raw.get('nextLink')
        if not page:return result
        check(path==K+'/fluxConfigurations','page')
        from urllib.parse import urlsplit, parse_qs
        u=urlsplit(page)
        args=parse_qs(u.query,strict_parsing=True)
        check(u.scheme=='https' and u.netloc=='management.azure.com' and not u.fragment
              and u.path.lower()==path.lower() and args.get('api-version')==[api]
              and len(args)==2 and all(k.lower() in ('api-version','$skiptoken','skiptoken') for k in args),'unsafe_page')
        n,h,data=request(page,'GET',{'Authorization':ARM})
        check(n==200,'page_io')
        raw=json.loads(data)
        result.extend(raw['value'])
    check(not raw.get('nextLink'),'partial')
    return result
def machine():
    obj=arm(T)
    p=obj['properties']
    tag=obj['tags']
    a,=p['agentPoolProfiles']
    check(obj['id'].lower()==T.lower() and tag['campaign']=='trg31aks-19d3b7b-261229' and tag['owner']=='trg31-research' and tag['qualification']=='power-only-v1','ownership')
    check(hashlib.sha256(p['resourceUID'].encode()).hexdigest()=='91326d32e194cefeb1b8729295da2d84ebe3f88e5634ca247a77fa6c6c4ce1a5','cluster_uid')
    check(p['apiServerAccessProfile']['enablePrivateCluster'] and not p['apiServerAccessProfile'].get('enablePrivateClusterPublicFQDN') and p['apiServerAccessProfile']['disableRunCommand'] and p['disableLocalAccounts'] and p['aadProfile']['enableAzureRBAC'],'privacy')
    check(p['securityProfile']['workloadIdentity']['enabled'] and p['networkProfile']['networkDataplane']=='cilium' and p['networkProfile']['networkPluginMode']=='overlay','network')
    check(not a.get('enableNodePublicIP') and a['nodeImageVersion']=='AKSUbuntu-2404gen2containerd-202612.17.0' and a['vmSize']=='Standard_D4as_v7' and a['maxPods']==110 and a['count']==2 and p['kubernetesVersion']=='1.35.10','pool')
    return p['powerState']['code'],p['provisioningState']
def guard():
    w=arm(W,LA)
    p=w['properties']
    check(w['tags']['campaign']=='trg31aks-19d3b7b-261229' and p['version']==C['guardVersion'] and p['state']=='Enabled','guard_version')
    check(p['parameters']['target']['value'].lower()==T.lower() and stamp(p['parameters']['limit']['value'])==stamp(LIMIT),'guard_limit')
    r,=items(W+'/runs',LA)
    check(r['properties']['status']=='Running' and r['properties']['workflow']['id'].lower()==(W+'/versions/'+C['guardVersion']).lower(),'guard_status')
    checks=items(r['id']+'/actions/Check/repetitions',LA)
    ok=[stamp(x['properties']['startTime']) for x in checks if x['properties']['status']=='Succeeded']
    check(ok and now()-max(ok)<140,'observer_lost')
    marks=items(r['id']+'/actions/Mark/repetitions',LA)
    m=[stamp(x['properties']['startTime']) for x in marks if x['properties']['status']=='Succeeded']
    check(len(m)<=1,'repeat')
    if m:
        check(cutoff is not None and stamp(START)<=m[0]<=now()+2,'unexpected_mark')
        ready(m[0])
    return min(stamp(LIMIT),m[0]+1920) if m else stamp(LIMIT)
BUNDLE='sha256:157989abc4d788f8ae06617af7657bc2c5ca4703899d88c55a701a3f6838a099'
SPLIT='sha256:b5b1d2ab8fe9c15b9ebec5e5f29949898155c4aa82822e2bfefe2672a09eb2dd'
CREATED='2026-12-30T06:37:16.9948482'

OLD={'trg31-h31-u':'uniform','trg31-h31-a':'adaptive','trg31-h31-read':'request'}
NAMES={'trg31-hc-u':'uniform','trg31-hc-a':'adaptive','trg31-hc-read':'request'}
def pinned(obj,digest=BUNDLE,repo='q1-source'):
    spec=obj['ociRepository']
    return (obj['sourceKind']=='OCIRepository' and spec['repositoryRef']['digest']==digest and
            spec['url']==C['registry']+'/trg/'+repo and spec.get('useWorkloadIdentity') is True and
            not spec.get('insecure') and not obj.get('suspend')
            and not spec['repositoryRef'].get('semver')
            and spec['repositoryRef'].get('tag') in (None,'','latest'))
def gitops():
    global available
    e,=items(K+'/extensions',EX)
    p=e['properties']
    check(e['name']=='trg31-flux' and p['extensionType'].lower()=='microsoft.flux' and p['version']=='1.26.7' and not p['autoUpgradeMinorVersion'] and p['configurationSettings']['multiTenancy.enforce']=='true','extension')
    check(p.get('currentVersion') in ('1.26.7',None,''),'version')
    f=items(K+'/fluxConfigurations',FC)
    pin,=[x for x in f if x['name']=='trg31-qualification']
    z=pin['properties']
    check(z['namespace']=='trg-aks-system' and z['scope'].lower()=='namespace' and pinned(z) and set(z['kustomizations'])=={'controller','green'},'foreign_pin')
    f=[x for x in f if x['name']!='trg31-qualification']
    check(p['configurationSettings']=={'multiTenancy.enforce':'true'},'resource_settings')
    check(p['scope']['cluster']['releaseNamespace']=='flux-system' and p['releaseTrain']=='Stable','extension_ownership')
    check(e['id'].lower()==(K+'/extensions/trg31-flux').lower(),'extension_resource')
    check(z['provisioningState'] in ('Creating','Updating','Succeeded'),'source_config')
    available=(z.get('complianceState')=='Compliant' or any(
        item.get('kind')=='OCIRepository' and item.get('name')=='trg31-qualification'
        and item.get('namespace')=='trg-aks-system' and any(v.get('type')=='Ready' and v.get('status')=='True'
        for v in item.get('statusConditions') or []) for item in z.get('statuses') or []))
    q,=[a for a in f if a['name']=='trg31-q1']
    x=q['properties']
    check(q['systemData']['createdAt'].startswith(CREATED) and x['scope'].lower()=='namespace' and
          x['namespace']=='trg-q1' and pinned(x,SPLIT) and set(x['kustomizations'])=={'bench','accounts'}
          and x['kustomizations']['bench']['dependsOn']==['accounts'],'prior')
    available=(available and p['provisioningState']=='Succeeded' and x['provisioningState']=='Succeeded' and x.get('complianceState')=='Compliant')
    prior,=[a for a in f if a['name']=='trg31-p2a01']
    previous=prior['properties']
    check(previous['namespace']=='trg-q1' and previous['scope'].lower()=='namespace'
          and pinned(previous,'sha256:6e61f288fd78bbe1ef2932d16659a73180fc6239e212b81797defdfc6eabb5c0') and previous['provisioningState']=='Succeeded','prior_pilot')
    last,=[a for a in f if a['name']=='trg31-p2a02']
    y=last['properties']
    check(y['namespace']=='trg-q1' and y['scope'].lower()=='namespace' and pinned(y,'sha256:4ab166556e5ec25b460b244c8a02992815b19e7a2ed5d87559b3cec730660e63') and y['provisioningState']=='Succeeded','prior_tcp')
    for n,dg in {'trg31-ata1':'sha256:1797547125ba6f8c6173d354dd9ad5f55916ac5a9294cbe348013273823e4567','trg31-p2c01':'sha256:bb7b9739e2905ed6ffe91dcbacfc1c2979b473fae997e658e7c43f929329b8b5'}.items():
        old,=[o for o in f if o['name']==n]
        z=old['properties']
        check(z['namespace']=='trg-q1' and z['scope'].lower()=='namespace' and pinned(z,dg) and z['provisioningState']=='Succeeded','predecessor')
    for old_name,ns in [('trg31-ap201','trg31-ap201'),('trg31-ap201-read','trg-q1')]:
        old,=[o for o in f if o['name']==old_name]
        z=old['properties']
        check(z['namespace']==ns and z['scope'].lower()=='namespace'
              and pinned(z,'sha256:7d8dca912109df7cf68b3b3c8ca9df694ef4b37f9e33784da9c8da12265203c5')
              and z['provisioningState']=='Succeeded','initial_pilot')
    for old_name,ns in [('trg31-ap202','trg31-ap202'),('trg31-ap202-read','trg-q1')]:
        old,=[o for o in f if o['name']==old_name]
        z=old['properties']
        check(z['namespace']==ns and z['scope'].lower()=='namespace'
              and pinned(z,'sha256:d0537c39bc662d07c78d607ef6dcf5ce0e9448d9a76670c5eb63284813d8773f')
              and z['provisioningState']=='Succeeded','experiment')
    pilot=[a for a in f if a['name'] not in ('trg31-ap202','trg31-ap202-read','trg31-q1','trg31-p2a01','trg31-p2a02','trg31-ata1','trg31-p2c01','trg31-ap201','trg31-ap201-read')]
    state={}
    historical=set()
    for obj in pilot:
        name=obj['name']
        check((name in NAMES or name in OLD) and name not in state and name not in historical,'concurrent')
        y=obj['properties']
        plan=(H31[OLD[name]] if name in OLD else C[NAMES[name]])['properties']
        digest=plan['ociRepository']['repositoryRef']['digest']
        check(y['namespace']==plan['namespace'] and y['scope'].lower()=='namespace' and pinned(y,digest,'h31-bundle' if name in OLD else 'hc-bundle')
          and set(y['kustomizations'])==set(plan['kustomizations']) and all(not v['prune'] and not v['force']
          and v['path']==plan['kustomizations'][k]['path'] and (v.get('dependsOn') or [])==(plan['kustomizations'][k].get('dependsOn') or []) for k,v in y['kustomizations'].items()),'pilot_binding')
        for k,sub in plan['kustomizations'].items():
            live=y['kustomizations'][k]
            check(bool(live.get('wait'))==sub['wait'] and (live.get('postBuild') or {}).get('substitute',{})==(sub.get('postBuild') or {}).get('substitute',{}) and
                  not (live.get('postBuild') or {}).get('substituteFrom'),'substitutions')
        check(y.get('provisioningState') not in ('Failed','Deleting','Canceled'),'flux_failed')
        if y.get('complianceState')=='Compliant':
            check(y.get('sourceSyncedCommitId')==digest,'flux_revision')
        if name in OLD:
            check(y.get('provisioningState')=='Succeeded' and y['sourceSyncedCommitId']==H31_BUNDLE,'h31_changed')
            historical.add(name)
            available=available and y.get('complianceState')=='Compliant'
        else:
            state[name]=(y.get('provisioningState'),y.get('complianceState'))
    check(historical==set(OLD),'missing_h31')
    return p['provisioningState'],state


MAX_PART=5*2**20
def sha(data):
    return hashlib.sha256(data).hexdigest()
def is_sha(value):
    return isinstance(value,str) and re.fullmatch('[a-f0-9]{64}',value)
def pack(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def document(data):
    def unique(pairs):
        row=dict(pairs)
        check(len(row)==len(pairs),'duplicate_field')
        return row
    doc=json.loads(data,object_pairs_hook=unique)
    check(type(doc) is dict,'receipt_format')
    return doc
def replicas(path,expected=None,optional=False,times=None):
    # Paths below are composed by the runbook. No listing and no URLs from receipts.
    check(re.fullmatch(r'ata1/result\.json|(?:h31|hc/r0[1-4])/(?:opening\.json|result\.json|clock(?:-pre)?\.json|(?:h31|hc)[ua]0[1-4]/(?:plan\.json|result\.json|evidence\.json\.gz(?:\.\d{3})?))',path),'path_scope')
    copy=None
    count=0
    for account in C['stores']:
        u='https://'+account+'.blob.core.windows.net/trg-qualification-01/'+path
        n,h,b=request(u,'GET',{'Authorization':BLOB,'x-ms-version':'2023-11-03',
                 'x-ms-date':email.utils.formatdate(usegmt=True)},limit=MAX_PART)
        if optional and n==404 and h.get('x-ms-error-code')=='BlobNotFound':continue
        check(n==200 and h.get('x-ms-server-encrypted')=='true' and b,'replica_io')
        check(expected is None or sha(b)==expected,'replica_hash')
        check(copy is None or copy==b,'replica_divergence')
        if times is not None:
            at=int(email.utils.parsedate_to_datetime(h['Last-Modified']).timestamp())
            check(stamp(START)<=at<=now()+5,'seal_time')
            times.append(at)
        copy=b
        count+=1
    check(count==2 or optional,'replica_missing')
    return count,copy
def linked(path,pin):
    check(is_sha(pin),'missing_hash')
    _,data=replicas(path,pin)
    obj=document(data)
    check(sha(data)==pin and pack(obj)==pack(document(data)),'receipt_encoding')
    return obj

def schedule():
    # Match plans/build.py p5_records(True) independently of the collector.
    rng=random.Random('trg.p5.v2:20261227')
    out=[]
    for budget in (120,180):
        orders=[['PeriodicUniform','Adaptive'],['Adaptive','PeriodicUniform']]*15
        rng.shuffle(orders)
        for pos,order in enumerate(orders,1):
            ident=f'p5v3-{budget}-{pos:02d}'
            events=[]
            for level in ('High','Medium','Low'):
                for j in range(1,5):
                    slot=level.lower()+'-'+str(j)
                    events.append(dict(slot=slot,criticality=level,event_id=ident+'-'+slot,offset_ms=rng.randrange(10000,28000)))
            out.append(dict(pair_id=ident,budget_cpm=budget,order=order,duration_s=72,
                  events=sorted(events,key=lambda e:e['offset_ms']),
                  warmup_ms=random.Random('trg.p5.shift:20261227:'+ident).randrange(4000)))
    rng.shuffle(out)
    check(sha(pack(out[0])+b'\n')=='2ec1e3efb05184b5bb8973118bdc8edc8286c6a0a762b80ea325445ccd7a3bed','p5_origin')
    return out
def folder(rank):
    return 'h31' if rank==1 else f'hc/r{rank:02d}'
def point(row):
    return (type(row) is list and len(row)==3 and all(type(v) is int and v>0 for v in row)
            and row[0]<=row[2])
def verify_clock(path,opening,result):
    pre=linked(path+'/clock-pre.json',result['pre_sha256'])
    full=linked(path+'/clock.json',result['clock_sha256'])
    for proof in (pre,full):
        rows=proof['samples']
        check(proof['pre_count']==481 and proof['period_ns']==250000000 and proof['threshold_ns']==5000000
              and proof['identity']==opening['identity'] and proof['error'] is None
              and proof['count']==len(rows)>=481 and all(point(x) for x in rows),'clock_selection')
        span=max(t-a for a,t,b in rows)-min(t-b for a,t,b in rows)
        check(proof['span_ns']==span<=5000000 and all(200000000<=y[0]-x[0]<=300000000
              for x,y in zip(rows,rows[1:])),'clock_bounds')
    check(pre['count']==481 and pre['samples']==full['samples'][:481]
          and full['count']==result['clock_samples'] and full['span_ns']==result['span_ns'],'clock_binding')
def verify_archive(path,state):
    aid=state['attempt']
    prefix='raw/'+aid+'/'
    names={'logs/identities.jsonl','logs/multi.jsonl','clock.json'}
    names.update('logs/'+aid+'-'+k+'.jsonl' for k in ('transport','status','collector'))
    names.update(prefix+s for s in ('p5.jsonl','p5-arm.jsonl','multi.json','source/public.raw',
                 'source/evidence_log.jsonl','source/access.jsonl'))
    files=state['files']
    check(state['archive_verified'] is True and state['absent']==[] and set(files)==names
          and all(type(v['bytes']) is int and v['bytes']>0 and is_sha(v['sha256']) for v in files.values())
          and files[prefix+'p5-arm.jsonl']['sha256']==state['arm_sha256']
          and files[prefix+'multi.json']['sha256']==state['inventory_sha256'],'archive_manifest')
    # Read each compressed segment from BOTH stores, bind each file in
    # memory. No file extraction. Scientific replay of journals is separate.
    parts=state['parts']
    check(type(parts) is list and 1<=len(parts)<=8,'parts_count')
    whole=bytearray()
    for i,info in enumerate(parts):
        part='evidence.json.gz'+('' if len(parts)==1 else f'.{i:03d}')
        check(info['name']==part and is_sha(info['sha256']),'part_name')
        _,data=replicas(path+'/'+aid+'/'+part,info['sha256'])
        check(info['bytes']==len(data) and (i+1==len(parts) or len(data)==MAX_PART)
              and (i!=0 or data.startswith(b'\x1f\x8b\x08')),'part_bytes')
        whole.extend(data)
    check(sha(whole)==state['compressed_sha256'],'archive_digest')
    stream=zlib.decompressobj(wbits=31)
    unpacked=stream.decompress(whole,64*2**20+1)
    del whole
    check(stream.eof and len(unpacked)<=64*2**20 and not stream.unused_data and not stream.unconsumed_tail,
          'archive_size')
    envelope=document(unpacked)
    del unpacked
    check(set(envelope)=={'files'} and set(envelope['files'])==names,'evidence_names')
    for name,value in envelope['files'].items():
        content=base64.b64decode(value,validate=True)
        check(files[name]==dict(bytes=len(content),sha256=sha(content)),'evidence_digest')

session_batch=None
def verify_pair(rank,result,prior,pin,original):
    global session_batch
    # Original compact JSON bytes are bound by both replicas. Re-sorting
    # parsed object keys can change integer-keyed maps to lexical order.
    check(pin==sha(original) and pack(document(original))==pack(result),'pair_encoding')
    if sha(pack(result))!=pin:
        emit('wire_order',rank=rank,same_order=(json.dumps(result,separators=(',',':'),allow_nan=False).encode()==original))
    legacy=(rank==1)
    ns='h31' if legacy else 'hc'
    path=folder(rank)
    revision=H31_REV if legacy else REV
    pair=PAIRS[rank-1]
    opened=linked(path+'/opening.json',result['opening_sha256'])
    ids=[(ns+k+f'{rank:02d}',s,'trg31-'+ns+'-'+k) for s in pair['order']
         for k in ('u' if s=='PeriodicUniform' else 'a',)]
    for obj,kind in ((opened,'opening'),(result,'result')):
        check(obj['schema']=='trg.aks.'+ns+'.'+kind+'/1' and obj['campaign']=='trg31-'+ns
              and obj['version']=='AKS-3.1-multi' and obj['pair_id']==pair['pair_id']
              and obj['rank']==rank and obj['started']==result['started']
              and [(a['attempt'],a['strategy'],a['namespace']) for a in obj['attempts']]==ids,'rank_identity')
        if not legacy:
            check(obj['predecessor']==dict(prefix=folder(rank-1),rank=rank-1,sha256=prior,disposition='acquired'),'rank_chain')
            batch=obj['batch']
            check(point(batch['anchor']) and batch==dict(first=FIRST,last=LAST,previous_sha256=PREVIOUS,
                  until=LIMIT,anchor=batch['anchor']) and (session_batch is None or batch==session_batch),'batch_binding')
            session_batch=batch
    check(opened['revision']==revision and all(x['phase']=='not_started' and x['attempted'] is False
          and x['completed'] is False for x in opened['attempts']),'opening_state')
    check(result['completed'] is True and result['phase']=='close' and not result.get('error')
          and point(result['started']) and point(result['ended']) and result['ended'][0]>=result['started'][2],
          'incomplete_rank')
    verify_clock(path,opened,result)
    previous=None
    for i,arm_result in enumerate(result['attempts']):
        aid,strategy,namespace=ids[i]
        p=path+'/'+aid
        state=linked(p+'/result.json',arm_result['result_sha256'])
        check(pack(arm_result)==pack(dict(state,result_sha256=arm_result['result_sha256']))
              and state['completed'] is True and state['phase']=='acquired' and state['events']==12
              and state['measurement_started'] is True and state['attempted'] is True
              and not state.get('error') and state['operator_exit']==0
              and state['unit']==pair['pair_id']+'-'+strategy.lower() and state['version_source']=='1.0',
              'arm_binding')
        plan=linked(p+'/plan.json',state['plan_sha256'])
        check(plan['schema']=='trg.aks.'+ns+'.plan/1' and plan['campaign']=='trg31-'+ns
              and plan['version']=='AKS-3.1-multi' and plan['famille']=='historique_31'
              and plan['rank']==rank and plan['target']=='aks' and plan['pair']==pair
              and plan['attempt']==aid and plan['strategy']==strategy and plan['namespace']==namespace
              and plan['unit']==state['unit'] and plan['revision']==revision and plan['pilot'] is False
              and plan['opening_sha256']==result['opening_sha256'] and plan['pre_sha256']==result['pre_sha256']
              and plan['previous_result_sha256']==previous,'arm_plan')
        line=plan['lineage']
        check(line['id']==state['unit'] and line['series_position']==2*rank-1+i and line['serie']=='p5'
              and line['version_source']==state['version_source'] and line['stimulus']['block']==rank
              and line['stimulus']['pair']==pair and line['stimulus']['strategy']==strategy
              and line['primary_sha256']=='40dd935611fa2681ed580c73b4cc63f888edd3c7f2c0ef5afe3dc652e774ce52','lineage')
        if legacy:
            check(sha(pack(line))==('993ab37ac2914e02c75885c20ac617699d03e039f5c79dd161f2b0ead7f1dc5c',
                  'b7deadad857b5dee2c32770da36606117a72e2227e7155114e47cdfb48c70899')[i],'h31_lineage')
        else:
            check(plan['predecessor']==result['predecessor'] and plan['batch']==session_batch
                  and plan['lineage_pins'][2*rank-2+i]==sha(pack(line)),'plan_predecessor')
        verify_archive(path,state)
        previous=arm_result['result_sha256']
    a,b=result['attempts']
    check(a['key_sha256']!=b['key_sha256'] and a['operator_identity']!=b['operator_identity'],'reuse')

def predecessor():
    checks={'opening':'6918de9aa4d6d0430f16fafab479fc161e42bbf4ae9584cf78bbc9bc1d631564','result':'af1ffcd6a522aeb8f2c753f7f1be8b2440821891288c75fa146238866d50999b'}
    for a in C['stores']:
        check(re.fullmatch(r'[a-z0-9]{3,24}',a),'store')
        for k,d in checks.items():
            n,h,b=request('https://'+a+'.blob.core.windows.net/trg-qualification-01/q1/'+k+'.json','GET',
                {'Authorization':BLOB,'x-ms-version':'2023-11-03','x-ms-date':email.utils.formatdate(usegmt=True)})
            check(n==200 and h.get('x-ms-server-encrypted')=='true' and hashlib.sha256(b).hexdigest()==d,'q1_proof')
        for k,d in [('opening','9b17a64b0d0e0d1219df74473b54eed7753e6e4fe6c119a7598baface6a2f28e'),('result','f2f12939f6a0c5a86b53a1d695d8f79cd09490848901934f70b9c4e050f4f4fa')]:
            n,h,b=request('https://'+a+'.blob.core.windows.net/trg-qualification-01/p2a01/'+k+'.json','GET',
                {'Authorization':BLOB,'x-ms-version':'2023-11-03','x-ms-date':email.utils.formatdate(usegmt=True)})
            check(n==200 and h.get('x-ms-server-encrypted')=='true' and hashlib.sha256(b).hexdigest()==d,'prior_proof')
            if k=='result':
                r=json.loads(b)
                check(r['phase']=='appraise' and not r['completed'] and not r['block'] and r['events']==0,'prior_result')
        for k,d in [('opening','6ff59b8faa742a6897e2aee10dac62eb3d5e9971498a95392136f1171ff5bbc2'),('result','84260717f5735e54f04b36d299125bca9725655b6627dcd5a5c2456f709bb5c8')]:
            n,h,b=request('https://'+a+'.blob.core.windows.net/trg-qualification-01/p2a02/'+k+'.json','GET',
                {'Authorization':BLOB,'x-ms-version':'2023-11-03','x-ms-date':email.utils.formatdate(usegmt=True)})
            check(n==200 and h.get('x-ms-server-encrypted')=='true' and hashlib.sha256(b).hexdigest()==d,'p2a02_proof')
            if k=='result':
                r=json.loads(b)
                check(r['completed'] and r['observation']['status']=='FAIL' and r['events']==6806,'prior_fail')
        for k,d in [('opening','d2ee5be90d5c9c9ca33d0023930b7faba8b2a0b110ab8c94a00f052909b17d24'),('result','1aaed4396979b9c46dc7dc853173878b4ec99428904d4f5e48010746f101c34c')]:
            n,h,b=request('https://'+a+'.blob.core.windows.net/trg-qualification-01/p2c01/'+k+'.json','GET',
                {'Authorization':BLOB,'x-ms-version':'2023-11-03','x-ms-date':email.utils.formatdate(usegmt=True)})
            check(n==200 and h.get('x-ms-server-encrypted')=='true' and hashlib.sha256(b).hexdigest()==d,'p2c01_proof')
            if k=='result':
                r=json.loads(b)
                check(r['completed'] and r['observation']['status']=='FAIL' and r['persisted_count']==6,'prior_ata')
        for k,d in [('opening','69634372879af9589092cdf6d5f3dd6a431435e0a976453d5744980aa089685c'),('result','c77b09e6cfd955ba8f35790a53ce19a877703dbe34c1e97f59116b566634ec8a')]:
            n,h,b=request('https://'+a+'.blob.core.windows.net/trg-qualification-01/ap201/'+k+'.json','GET',
                {'Authorization':BLOB,'x-ms-version':'2023-11-03','x-ms-date':email.utils.formatdate(usegmt=True)})
            check(n==200 and h.get('x-ms-server-encrypted')=='true' and hashlib.sha256(b).hexdigest()==d,'retry_proof')
            if k=='result':
                r=json.loads(b)
                check(not r['completed'] and not r['attempted'] and r['phase']=='controller'
                      and r['error']=='initial_state' and 'baseline' not in r and r['marked']==6 and r['events']==294,'retry_contract')
        for k in ('opening','result'):
            n,h,b=request('https://'+a+'.blob.core.windows.net/trg-qualification-01/ap202/'+k+'.json','GET',
                {'Authorization':BLOB,'x-ms-version':'2023-11-03','x-ms-date':email.utils.formatdate(usegmt=True)})
            check(n==200 and h.get('x-ms-server-encrypted')=='true' and hashlib.sha256(b).hexdigest()==C['prior'][k],'ap202_seal')
            doc=json.loads(b)
            check(doc['run_id']=='ap202' and doc['retry_of']=='ap201' and doc['unit']=='trg31-pilot-A-P2','ap202_unit')
    _,body=replicas('ata1/result.json')
    obj=document(body)
    check(obj['scope']=='ata1' and obj['revision']=='99200d8cb23879fb1824ec1b38c75fe722ae487f'
          and obj['yaml_sha256']=='47fe2d0ec503eaa89a057fa280cb4b7ece9ca0dad7974590baf242c65a93b0fe','bootstrap_pin')
    r=obj['receipt']
    check(r['ok'] and r['phase']=='established' and r['created'] and r['established'] and r['names_accepted']
          and r['dry_run'] and r['json_sha256']=='9bada4c79e5187f3cdc2623246d78fe3231ce7a2ef418a2adcadedcfaa7f187e'
          and is_sha(r['uid_sha256']),'crd_not_confirmed')
    _,raw=replicas('h31/result.json',PREVIOUS)
    verify_pair(1,document(raw),None,PREVIOUS,raw)

def bindings():
    check(all(re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',x) for x in (START,LIMIT))
          and stamp(LIMIT)-stamp(START)==44*60,'window_binding')
    check(type(FIRST) is type(LAST) is int and FIRST==2 and FIRST<=LAST<=4
          and is_sha(PREVIOUS) and PREVIOUS!='0'*64,'first_batch')
    root,sep,cluster=T.lower().partition('/providers/microsoft.containerservice/managedclusters/')
    check(sep and cluster=='aks-trg31-19d3b7b' and re.fullmatch(
          r'/subscriptions/[0-9a-f-]{36}/resourcegroups/rg-trg31aks-19d3b7b-261229',root)
          and W.lower()==root+'/providers/microsoft.logic/workflows/trg31-hc-guard','scope_binding')
    check(len(C['stores'])==2 and len(set(C['stores']))==2 and
          all(re.fullmatch('[a-z0-9]{3,24}',x) for x in C['stores']),'stores_binding')
    check(all(re.fullmatch('[a-f0-9]{64}',C['prior'][n]) for n in ('opening','result')),'proof_binding')
    check(re.fullmatch(r'oci://[a-z0-9]{5,50}\.azurecr\.io',C['registry'])
          and re.fullmatch('[a-f0-9]{40}',REV),'acr_binding')
    registry=C['registry'][6:]
    d=C['request']['properties']['ociRepository']['repositoryRef']['digest']
    check(re.fullmatch('sha256:[a-f0-9]{64}',d) and d!='sha256:5a24c4cb1dc83806542079f54a3e550f86f9a71eb71fdd2c3fe6e927a774c286','digest_binding')
    check(d!=H31_BUNDLE and set(H31)==set(OLD.values()),'prior_bindings')
    suffix=f'/r{FIRST:02d}-r{LAST:02d}'
    for old,names,group,sha,src in ((True,OLD,H31,H31_BUNDLE,'h31'),(False,NAMES,C,d,'hc')):
        for name,key in names.items():
            plan=group[key]['properties']
            ns='trg-q1' if key=='request' else name
            check(plan['scope']=='namespace' and plan['namespace']==ns and pinned(plan,sha,src+'-bundle')
                  and plan['ociRepository']['repositoryRef']=={'digest':sha},'namespace_binding')
            ks=plan['kustomizations']
            check(set(ks)==({'collector'} if key=='request' else {'bench','accounts'}),'resource_binding')
            for part,spec in ks.items():
                path='./experiments/trg-3-1-aks/'+src+'/'+ns+('' if part=='collector' else '/'+part)
                if not old and part!='accounts':path+=suffix
                check(spec['path']==path and spec['prune'] is False and spec['force'] is False
                      and spec['wait']==(part=='accounts')
                      and spec.get('dependsOn',[])==(['accounts'] if part=='bench' else []),'path_binding')
                post=spec.get('postBuild',{})
                check(not post.get('substituteFrom'),'substitution_binding')
                sub=post.get('substitute',{})
                if part!='collector':
                    check(sub==({'REGISTRY':registry} if part=='bench' else {}),'workload_binding')
                elif old:
                    check(set(sub)=={'REGISTRY','P5_IMAGE','REVISION','TRG_PRIMARY','TRG_SECONDARY',
                          'TRG_PRIMARY_CLIENT_ID','TRG_SECONDARY_CLIENT_ID','AZURE_TENANT_ID'}
                          and sub['REGISTRY']==registry and {sub['TRG_PRIMARY'],sub['TRG_SECONDARY']}==set(C['stores'])
                          and sub['REVISION']==H31_REV and sub['P5_IMAGE']==registry+'/trg/h31-pilot@'+H31_DRIVER,
                          'prior_collector')
                else:
                    ref=H31['request']['properties']['kustomizations']['collector']['postBuild']['substitute']
                    check(sub==dict(ref,REVISION=REV,HC_UNTIL=LIMIT,P5_IMAGE=sub['P5_IMAGE'])
                          and re.fullmatch(re.escape(registry)+'/trg/hc-pilot@sha256:[a-f0-9]{64}',sub['P5_IMAGE'])
                          and not sub['P5_IMAGE'].endswith(H31_DRIVER),'collector_binding')

def close():
    # Bound confirmation separately. No workload request is permitted here.
    global cutoff,lease
    cutoff=(min(now(),cutoff[0],lease[0] if lease else cutoff[0])+480,
            min(time.monotonic(),cutoff[1],lease[1] if lease else cutoff[1])+480)
    lease=None
    next_stop=0
    while time.monotonic()<cutoff[1] and now()<cutoff[0]:
        try:
            state,m=machine()
            if state=='Stopped' and m=='Succeeded':
                emit('stopped')
                return
            if state!='Stopped' and m not in ('Starting','Stopping','Updating') and time.monotonic()>=next_stop:
                next_stop=time.monotonic()+45
                emit('stop',http=arm(T+'/stop',method='POST'))
        except Exception as ex:
            emit('stop-pending',kind=type(ex).__name__)
        time.sleep(max(0,min(15,cutoff[0]-now(),cutoff[1]-time.monotonic())))
    raise ValueError('stop_unconfirmed')

def no_p5q():
    # No read error, generic 404, or missing container can stand in for BlobNotFound.
    missing=0
    for a in C['stores']:
        for k in ('opening','result'):
            n,h,_=request('https://'+a+'.blob.core.windows.net/trg-qualification-01/p5q/'+k+'.json','GET',
                {'Authorization':BLOB,'x-ms-version':'2023-11-03','x-ms-date':email.utils.formatdate(usegmt=True)})
            check(n==404 and h.get('x-ms-error-code')=='BlobNotFound','p5q_not_vacant')
            missing+=1
    check(missing==4,'p5q_partial')
    emit('p5q_absent',checks=missing)


def vacant():
    # r01 cannot be opened in this batch. The three HC configurations must
    # also be absent initially. Check both replicas for every authorized rank.
    for rank in range(1,LAST+1):
        for kind in ('opening','result'):
            n,_=replicas(f'hc/r{rank:02d}/{kind}.json',optional=True)
            check(n==0,'occupied')
def run():
    global ARM,BLOB
    no_p5q()
    check(machine()==('Stopped','Succeeded'),'precheck_power')
    predecessor()
    early=stamp(START)-now()
    if 0<early<=660:
        vacant()
        check(not gitops()[1] and guard()==stamp(LIMIT),'pre_safety')
        emit('standby',seconds=int(early))
        time.sleep(max(0,stamp(START)-now()+0.1))
        ARM=token("https://management.azure.com/")
        BLOB=token("https://storage.azure.com/")
    check(stamp(START)<=now()<stamp(START)+185,'start_window')
    check(machine()==('Stopped','Succeeded') and not gitops()[1],'initial_state')
    vacant()
    predecessor()
    no_p5q()
    check(not gitops()[1] and available and machine()==('Stopped','Succeeded'),'post_standby')
    check(guard()==stamp(LIMIT) and stamp(START)<=now()<stamp(START)+185,'startup_time')
    last=None
    sent=install=None
    rank=FIRST
    prior=PREVIOUS
    prior_at=0
    cap(stamp(LIMIT))
    try:
        emit('start',http=arm(T+'/start',method='POST'))
        while remaining()>12:
            cap(guard())
            p,m=machine()
            if (p,m)==('Running','Succeeded'):
                ready(int(now()))
            e,state=gitops()
            check(m not in ('Failed','Canceled') and e not in ('Deleting','Canceled'),'provisioning')
            ia,ha=state.get('trg31-hc-u',(None,None))
            ib,hb=state.get('trg31-hc-a',(None,None))
            f,h=state.get('trg31-hc-read',(None,None))
            opened=finished=0
            if sent is not None:
                times=[]
                finished,data=replicas(folder(rank)+'/result.json',optional=True,times=times)
                if finished==2:
                    result=document(data)
                    pin=sha(data)
                    if result.get('completed') is not True:
                        emit('rank_error',rank=rank,sha256=pin)
                        raise ValueError('incomplete_rank')
                    sealed_at=max(times)
                    check(sealed_at>prior_at,'nonprogress')
                    verify_pair(rank,result,prior,pin,data)
                    check(remaining()>0,'late_proof')
                    emit('receipt',rank=rank,sha256=pin,arms=2,complete=True,sealed=sealed_at)
                    if rank==LAST:
                        return
                    renew(sealed_at)
                    prior,prior_at=pin,sealed_at
                    rank+=1
                    emit('progress',rank=rank-1,next_rank=rank,limit=int(min(lease[0],cutoff[0])))
                    continue
                opened,_=replicas(folder(rank)+'/opening.json',optional=True)
            bound=int(min(lease[0],cutoff[0]) if lease else cutoff[0])
            x=(p,m,e,ia,ha,ib,hb,f,h,rank,opened,finished,bound)
            if last!=x:
                emit('watch',power=p,operation=m,extension=e,objects=[ia,ib],applied=[ha,hb],
                     config=f,health=h,rank=rank,opened=opened,completed=finished,limit=bound)
                last=x
            if install is None:
                check(not state,'concurrent')
                if (p,m)==('Running','Succeeded') and available and e=='Succeeded':
                    vacant()
                    check(remaining()>700,'bootstrap_time')
                    install=time.monotonic()
                    emit('adaptive',http=arm(K+'/fluxConfigurations/trg31-hc-a',FC,'PUT',C['adaptive']))
                    emit('uniform',http=arm(K+'/fluxConfigurations/trg31-hc-u',FC,'PUT',C['uniform']))
                elif remaining()<=700:raise ValueError('no_progress')
            elif sent is None:
                check('trg31-hc-read' not in state and time.monotonic()-install<360,'install_window')
                if ia==ib=='Succeeded' and ha==hb=='Compliant':
                    no_p5q()
                    vacant()
                    check(gitops()[1]=={'trg31-hc-u':('Succeeded','Compliant'),'trg31-hc-a':('Succeeded','Compliant')}
                          and available and machine()==('Running','Succeeded'),'changed')
                    cap(guard())
                    check(remaining()>600,'short_window')
                    sent=time.monotonic()
                    emit('flux',http=arm(K+'/fluxConfigurations/trg31-hc-read',FC,'PUT',C['request']))
            elif rank==FIRST and time.monotonic()-sent>300 and not opened:raise ValueError('no_opening')
            pause(10)
        raise ValueError('window')
    finally:
        close()

try:
    bindings()
    PAIRS=schedule()
    BLOB=token("https://storage.azure.com/")
    ARM=token("https://management.azure.com/")
    run()
except Exception as x:
    code=str(x) if type(x)==ValueError and re.fullmatch('[a-zA-Z0-9_]{1,60}',str(x)) else type(x).__name__
    import traceback
    emit('halt',reason=code,line=traceback.extract_tb(x.__traceback__)[-1].lineno)
    raise RuntimeError(code) from None
