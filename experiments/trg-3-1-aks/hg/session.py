"""Azure Automation, HD continuation of sealed P5 ranks, by consecutive batches.

HG revision. Keep HD paths, acquisition guards and the HC predecessor. The HF
control is checked separately and never advances the primary queue or lease.
Start once. Work is bounded by the fixed UTC limit, the first observed
readiness, and an independent 15 minute lease. Only a new, consecutive,
fully verified pair renews that lease. No retries of measurements. No
interpretation of scientific outcomes in this technical stop controller.
"""
import random, zlib, copy
from urllib.parse import urlsplit, parse_qs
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
REV='daa394cef165d4a6845ca2fd52baa6865ac00919'
DRIVER='sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824'
HD_BUNDLE='sha256:20dabcb9998667057c48dc3d98183943740804b36f6c6938c9f883f8120a4957'
HC_REV='f83d35977e26197181588467abc2880632b45f7d'
HC_DRIVER='sha256:5650c38a9c430087c26d1368da3ead40f3f3f639a9808ae5293b25b20e88c408'
HC_UNTIL='2026-12-30T13:38:11Z'
HC_R04='074155c3b2c418cb0f7110a46e9153d97064860e86c314b760ccaf3eb75aad18'
HF_REV='94b72d04437eb3f6ae45b2cf85ef1aff9601a7ee'
HF_DRIVER='sha256:e3c750a1748769ba5b29eff0e0cda8d447a9a96d6ea9ec6732401cac14c3f827'
HF_BUNDLE='sha256:0a6df258dde081c95c9ddba30d0d33be4383a36b6057e2f889699cbfefda25db'
HF_PATH='hf/r01'
HF_READER='sha256:9ae7ed8fc596b804d932796470006528bce310c53f4d52196fc3a1078d45508f'
HF=C['hf']
H31_RESULT='7a8b08dac5c7984dffa598dcbb3af992f84b97e670fc3d20051df46a5439811a'
SEED=C['previousBatchPin']
PREVLOTS=C['previousLots']
LOTS=C['lots']
ARM='https://management.azure.com/'
BLOB='https://storage.azure.com/'
TOKENS={}
OWNERS={}
FROZEN={}
ETAGS={}
PROPAGATING={}
FX=K+'/fluxConfigurations/'
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):raise ValueError("redirect")
opener=urllib.request.build_opener(NoRedirect)
now=time.time
cutoff=lease=None
advanced=False
def ready(seen):
    global lease
    cap(seen+116*60)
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
def wire(url,method,headers,payload=None,limit=4194304):
    req=urllib.request.Request(url,method=method,headers=headers,data=payload)
    try:
        with opener.open(req,timeout=min(12,remaining())) as res:
            b=res.read(limit+1)
            check(len(b)<=limit,'bound')
            return res.status,res.headers,b
    except urllib.error.HTTPError as ex:
        return ex.code,ex.headers,b''
def token(resource,refresh=False):
    cached=TOKENS.get(resource)
    if not refresh and cached and cached[0]>time.monotonic():
        return cached[1]
    url=os.getenv('IDENTITY_ENDPOINT')+'?resource='+resource
    h={'X-IDENTITY-HEADER':os.environ['IDENTITY_HEADER'],'Metadata':'True'}
    n,_,b=wire(url,'GET',h)
    check(n==200,'identity')
    value=json.loads(b)
    ttl=1200
    for field in ('expires_on','expires_in'):
        raw=str(value.get(field,''))
        if raw.isdigit():
            ttl=min(ttl,int(raw)-(now() if field=='expires_on' else 0)-300)
    result='Bearer '+value['access_token']
    TOKENS[resource]=(time.monotonic()+max(0,ttl),result)
    return result
def request(url,method,headers,payload=None,limit=4194304):
    resource=headers['Authorization']
    check((resource==ARM and url.startswith(ARM)) or (resource==BLOB and method=='GET'
          and any(url.startswith('https://'+a+'.blob.core.windows.net/trg-qualification-01/')
                  for a in C['stores'])),'request_scope')
    h=dict(headers,Authorization=token(resource))
    response=wire(url,method,h,payload,limit)
    if method=='GET' and response[0]==401:
        h['Authorization']=token(resource,True)
        response=wire(url,method,h,payload,limit)
    return response
def arm(path,api=AK,method='GET',body=None,etag=None,page=None):
    check(path in (T,W) or path.startswith((T+'/',W+'/')),'scope')
    check('..' not in path and '?' not in path and '#' not in path,'path')
    check(method=='GET' or (method=='POST' and path in (T+'/start',T+'/stop'))
          or (method=='PATCH' and path in {FX+n for n in NAMES} and api==FC),'verb')
    url='https://management.azure.com'+path+'?api-version='+api
    if page is not None:
        u=urlsplit(page)
        args=parse_qs(u.query,strict_parsing=True,keep_blank_values=True)
        check(method=='GET' and len(page)<16384 and u.scheme=='https'
              and u.netloc=='management.azure.com' and not u.fragment
              and u.path.lower()==path.lower() and args.get('api-version')==[api]
              and all(len(v)==1 and k.lower() in ('api-version','$skiptoken','skiptoken',
                    '$skip','$top','continuationtoken','$continuationtoken') for k,v in args.items()),'unsafe_page')
        url=page
    headers={'Authorization':ARM,'Content-Type':'application/json'}
    if method=='PATCH' and etag:
        headers['If-Match']=etag
    for i in range(3 if method=='GET' else 1):
        try:
            n,h,b=request(url,method,headers,json.dumps(body).encode() if body is not None else (b'' if method=='POST' else None))
            if n in (200,201,202,204):
                if method!='GET':return n
                obj=document(b)
                if path in {FX+n for n in NAMES} and h.get('ETag'):
                    obj['_match']=h.get('ETag')
                return obj
            if method!='GET' or n not in (408,429,500,502,503,504):raise ValueError('ARM_'+str(n))
        except (urllib.error.URLError,TimeoutError):
            if method!='GET':raise
        pause(2**i)
    raise ValueError('ARM_transport')
def items(path,api):
    seen=set()
    result=[]
    page=None
    for _ in range(64):
        raw=arm(path,api,page=page)
        check(type(raw.get('value')) is list,'missing_list')
        result.extend(raw['value'])
        check(len(result)<=2048,'size')
        page=raw.get('nextLink')
        if not page:return result
        check(page not in seen,'page_cycle')
        seen.add(page)
    raise ValueError('partial')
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
    expected=[f"https://{C['stores'][0]}.blob.core.windows.net/trg-qualification-01/hc/r{i:02d}/result.json"
              for i in range(FIRST,LAST)]
    check(w['tags']['qualification']=='hc' and w['id'].lower()==W.lower()
          and p['parameters']['identity']['value'].lower()==
          W.lower().split('/providers/microsoft.logic/')[0]+'/providers/microsoft.managedidentity/userassignedidentities/uai-trg31-stop','guard_identity')
    check(p['parameters']['keys']['value']==expected and p['parameters']['first']['value']==FIRST
          and p['parameters']['seed']['value']==PREVIOUS,'guard_checkpoints')
    runs=items(W+'/runs',LA)
    active=[x for x in runs if x['properties']['status']=='Running']
    check(len(active)==1 and len(runs)==1+len(C['history']),'guard_count')
    r=active[0]
    prior=[]
    for run in runs:
        record=run['properties']
        name=run['name']
        check(re.fullmatch('[a-zA-Z0-9._-]{1,128}',name)
              and run['id'].lower()==(W+'/runs/'+name).lower(),'guard_run_id')
        if record['status']=='Running':continue
        parent=record['workflow']['id']
        version=parent.rsplit('/',1)[-1]
        check(parent.lower()==(W+'/versions/'+version).lower()
              and version!=C['guardVersion'] and record.get('endTime')
              and modified(record['endTime'])<=modified(r['properties']['startTime']),
              'guard_history_identity')
        prior.append(dict(name=name,status=record['status'],version=version))
    check(sorted(prior,key=lambda x:x['name'])==sorted(C['history'],key=lambda x:x['name']),
          'guard_history')
    check(r['properties']['status']=='Running' and r['properties']['workflow']['id'].lower()==(W+'/versions/'+C['guardVersion']).lower(),'guard_status')
    check(r['id'].lower().startswith(W.lower()+'/runs/') and r['id'].count('/')==W.count('/')+2,'guard_run')
    checks=items(r['id']+'/actions/Check/repetitions',LA)
    ok=[stamp(x['properties']['startTime']) for x in checks if x['properties']['status']=='Succeeded']
    check(ok and now()-max(ok)<140,'observer_lost')
    marks=items(r['id']+'/actions/Mark/repetitions',LA)
    m=[stamp(x['properties']['startTime']) for x in marks if x['properties']['status']=='Succeeded']
    check(len(m)<=1,'repeat')
    if m:
        check(cutoff is not None and stamp(START)<=m[0]<=now()+2,'unexpected_mark')
        ready(m[0])
    return min(stamp(LIMIT),m[0]+116*60) if m else stamp(LIMIT)
BUNDLE='sha256:157989abc4d788f8ae06617af7657bc2c5ca4703899d88c55a701a3f6838a099'
SPLIT='sha256:b5b1d2ab8fe9c15b9ebec5e5f29949898155c4aa82822e2bfefe2672a09eb2dd'
CREATED='2026-12-30T06:37:16.9948482'

OLD={'trg31-h31-u':'uniform','trg31-h31-a':'adaptive','trg31-h31-read':'request'}
NAMES={'trg31-hc-u':'uniform','trg31-hc-a':'adaptive','trg31-hc-read':'request'}
def pinned(obj,digest=BUNDLE,repo='q1-source'):
    spec=obj['ociRepository']
    return (obj.get('repositoryPublicKey') in (None,'') and obj['sourceKind']=='OCIRepository' and spec['repositoryRef']['digest']==digest and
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
    history={}
    live={}
    for obj in pilot:
        name=obj['name']
        check(name in OLD or name in NAMES,'concurrent')
        wants=history if name in OLD else live
        check(name not in wants,'duplicate_config')
        wants[name]=obj
        if name in OLD:
            y=obj['properties']
            check(agrees(y,H31[OLD[name]],'h31-bundle') and y['provisioningState']=='Succeeded'
                  and y['sourceSyncedCommitId']==H31_BUNDLE,'h31_changed')
            available=available and healthy(y)
        else:
            owner(obj,name)
            if name in FROZEN and snapshot(obj)!=FROZEN[name]:
                # A LIST may still reflect the exact predecessor after a GET
                # has acknowledged the new object. Re-read the same owned
                # object and wait for LIST, without accepting a third spec.
                require_old_snapshot(obj,name)
                direct=stable_current(name)
                unchanged(direct,name)
                wants[name]=direct
                available=False
    check(set(history)==set(OLD) and set(live)==set(NAMES),'missing_flux')
    return {NAMES[name]:obj for name,obj in live.items()}

def owner(obj,name):
    check(name in NAMES and obj['name']==name and obj['id'].lower()==(FX+name).lower()
          and obj['type'].lower().endswith('microsoft.kubernetesconfiguration/fluxconfigurations'),'owner_id')
    p=obj['properties']
    check(p.get('repositoryPublicKey') in (None,''),'unexpected_repository_key')
    check(p['namespace']==('trg-q1' if NAMES[name]=='request' else name)
          and p['scope'].lower()=='namespace' and not p.get('suspend')
          and p['provisioningState'] not in ('Failed','Deleting','Canceled'),'owner_scope')
    # The provider can return null for both principal fields. Never treat
    # their absence as proof of the caller or grant authority from them.
    meta=obj['systemData']
    identity=sha(pack([obj['id'].lower(),obj['type'].lower(),obj['name'],p['namespace'],p['scope'],
                       meta['createdAt'],meta.get('createdBy'),meta.get('createdByType'),obj.get('tags')]))
    check(meta['createdAt'] and OWNERS.setdefault(name,identity)==identity,'owner_changed')
    check(not p.get('configurationProtectedSettings') and not any((p.get(k) or {}).get('url')
          for k in ('gitRepository','bucket','azureBlob')),
          'unexpected_source')
def modified(x):
    # Azure can return a seventh fractional digit. Preserve that precision.
    m=re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(?:Z|\+00:00)?',x)
    check(m,'modification_date')
    return stamp(x)*10**9+int((m[2] or '').ljust(9,'0'))
def spec_hash(p):
    # During OCI updates ARM emits null instead of the empty SSH key.
    # Neither a nonempty key nor a different source can be adopted.
    check(p.get('repositoryPublicKey') in (None,''),'unexpected_repository_key')
    state={'repositoryPublicKey','complianceState','errorMessage','provisioningState','sourceSyncedCommitId',
           'sourceUpdatedAt','statusUpdatedAt','statuses'}
    return sha(pack({k:v for k,v in p.items() if k not in state}))
def snapshot(obj):
    m=obj['systemData']
    check(modified(m['lastModifiedAt'])>=modified(m['createdAt']),'resource_dates')
    return (spec_hash(obj['properties']),m['lastModifiedAt'],m.get('lastModifiedBy'),m.get('lastModifiedByType'))
def tag(obj):
    return obj.get('_match') or obj.get('etag') or obj.get('eTag')
def current(name):
    obj=arm(FX+name,FC)
    owner(obj,name)
    return obj
def unchanged(obj,name):
    check(snapshot(obj)==FROZEN[name],'spec_changed')
def require_old_snapshot(obj,name):
    known=PROPAGATING.get(name)
    check(known and time.monotonic()<known['until'] and snapshot(obj)==known['snapshot']
          and agrees(obj['properties'],known['model']),'spec_changed')
def stable_current(name):
    while True:
        obj=current(name)
        if name not in FROZEN or snapshot(obj)==FROZEN[name]:
            return obj
        require_old_snapshot(obj,name)
        pause(2)
def inspect_all(models,last=None,initial=False,transitioning=()):
    # No Flux change can rely on a LIST snapshot alone. The target
    # is the last direct read, immediately before the PATCH that uses it.
    for name in sorted(NAMES,key=lambda n:n==last):
        # A status-only transition can finish. Recheck the exact frozen
        # spec on every poll and never PATCH a transitional target.
        deadline=time.monotonic()+45
        while True:
            obj=stable_current(name)
            p=obj['properties']
            model=models[NAMES[name]]
            check(agrees(p,model),'prior_changed')
            if NAMES[name] in transitioning or healthy(p):break
            check(not initial and time.monotonic()<deadline and remaining()>15
                  and p.get('sourceSyncedCommitId') in (None,'',digest(model)),'prior_status')
            pause(2)
        if initial:
            check(name not in FROZEN,'rebind')
            FROZEN[name]=snapshot(obj)
            ETAGS[name]=tag(obj)
        unchanged(obj,name)
        if ETAGS[name]:
            check(tag(obj)==ETAGS[name],'etag_changed')
    return obj
def digest(model):
    return model['properties']['ociRepository']['repositoryRef']['digest']
def substitutions(model):
    return model['properties']['kustomizations']['collector']['postBuild']['substitute']
def agrees(y,model,repo='hc-bundle'):
    plan=model['properties']
    if (y['namespace']!=plan['namespace'] or y['scope'].lower()!='namespace'
        or not pinned(y,digest(model),repo)
        or set(y['kustomizations'])!=set(plan['kustomizations'])):
        return False
    for k,target in plan['kustomizations'].items():
        v=y['kustomizations'][k]
        post=v.get('postBuild') or {}
        if (v['prune'] is not False or v['force'] is not False or v['path']!=target['path']
            or (v.get('dependsOn') or [])!=(target.get('dependsOn') or [])
            or bool(v.get('wait'))!=target['wait'] or post.get('substituteFrom')
            or (post.get('substitute') or {})!=((target.get('postBuild') or {}).get('substitute') or {})):
            return False
    return True
def healthy(p):
    return (p['provisioningState']=='Succeeded' and p.get('complianceState')=='Compliant'
            and p.get('sourceSyncedCommitId')==p['ociRepository']['repositoryRef']['digest'])
def settled(objects,models,changes=None):
    ok=available
    for key,obj in objects.items():
        p=obj['properties']
        change=(changes or {}).get(key)
        check(agrees(p,models[key]),'foreign_config')
        if not healthy(p):
            check(p.get('sourceSyncedCommitId') in (None,'',digest(models[key]),
                  digest(change['old']) if change else None),'foreign_revision')
            ok=False
        if change:
            # The digest stays constant after the first transition. An old
            # compliance report or the source revision alone cannot attest a
            # new Kustomization path. Require a later ARM synchronization.
            report=p.get('statusUpdatedAt')
            if (not report or (change['before'] and stamp(report)<=stamp(change['before']))
                or stamp(report)<change['sent']):
                ok=False
    return ok
def update(key,old,new,changes):
    name,=[n for n in NAMES if NAMES[n]==key]
    check(key not in changes,'repeat_patch')
    expected={k:(new if k in changes else old)[k] for k in old}
    obj=inspect_all(expected,last=name,transitioning=changes if key!='request' else ())
    p=obj['properties']
    part='collector' if key=='request' else 'bench'
    wanted=new[key]['properties']
    # Construct the exact postcondition from the verified live object.
    # No account, force, prune, dependency, wait or identity edits.
    after=copy.deepcopy(p)
    path=wanted['kustomizations'][part]['path']
    check(after['kustomizations'][part]['path']!=path,'same_path')
    after['kustomizations'][part]['path']=path
    delta={'kustomizations':{part:{'path':path}}}
    if digest(old[key])!=digest(new[key]):
        check(FIRST==5 and digest(old[key])==(HF_READER if key=='request' else HF_BUNDLE) and digest(new[key])==HD_BUNDLE,
              'unexpected_upgrade')
        after['ociRepository']['repositoryRef']['digest']=digest(new[key])
        delta['ociRepository']={'repositoryRef':{'digest':digest(new[key])}}
    if key=='request':
        values=after['kustomizations']['collector']['postBuild']['substitute']
        switch=digest(old[key])==HF_READER
        keys=('HC_PREVIOUS_SHA256','HC_UNTIL','P5_IMAGE','REVISION') if switch else ('HC_PREVIOUS_SHA256','HC_UNTIL')
        edited={k:substitutions(new[key])[k] for k in keys
                if values.get(k)!=substitutions(new[key])[k]}
        check('HC_PREVIOUS_SHA256' in edited and (not switch or (
              set(edited)==set(keys) and edited['HC_PREVIOUS_SHA256']==HC_R04
              and edited['REVISION']==REV and edited['P5_IMAGE']==C['registry'][6:]+'/trg/hc-pilot@'+DRIVER)),
              'reader_change')
        values.update(edited)
        # The Managed Flux provider replaces this dictionary on PATCH.
        # Editing a subset locally must still transmit all original bindings.
        check(values==substitutions(new[key]),'incomplete_substitutions')
        delta['kustomizations'][part]['postBuild']={'substitute':copy.deepcopy(values)}
    check(agrees(after,new[key]),'diff_scope')
    desired=spec_hash(after)
    before=FROZEN[name]
    start=time.monotonic()
    sent=int(now())
    # No synthetic '*' precondition. Without an ETag the following reads
    # detect observable drift only and require an exclusive external writer.
    check(remaining()>(600 if key=='request' else 605),'patch_expiry')
    code=arm(FX+name,FC,'PATCH',{'properties':delta},etag=tag(obj))
    emit('patch',part=key,path=path,http=code,conditional=bool(tag(obj)))
    check(code in (200,202),'patch_response')
    # Never replay an uncertain write. Both the preceding revision and the
    # exact new revision are permitted during propagation, nothing else.
    while time.monotonic()-start<90:
        fresh=current(name)
        state=snapshot(fresh)
        if state==before or (state[0]==desired and state[1:]==before[1:]
                             and agrees(fresh['properties'],new[key])):
            # Neither the exact old record nor a new spec without its
            # modification receipt authorizes a second PATCH.
            pause(2)
            continue
        check(state[0]==desired and modified(state[1])>modified(before[1])
              and stamp(state[1])>=sent-5 and stamp(state[1])<=now()+5
              and agrees(fresh['properties'],new[key]),'patch_divergence')
        PROPAGATING[name]=dict(snapshot=before,model=old[key],until=time.monotonic()+90)
        FROZEN[name]=state
        ETAGS[name]=tag(fresh)
        changes[key]=dict(old=old[key],sent=sent,before=p.get('statusUpdatedAt'))
        expected[key]=new[key]
        inspect_all(expected,transitioning=changes)
        return
    raise ValueError('patch_unconfirmed')

def wait_sync(models,changes,tolerance,why):
    # A pending status cannot extend either deadline. settled() still
    # rejects foreign configurations and unrelated source revisions.
    until=time.monotonic()+tolerance
    while True:
        check(observe()==('Running','Succeeded'),'lost_ready')
        if settled(gitops(),models,changes):
            return
        check(time.monotonic()<until and remaining()>20,why)
        pause(5)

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
    check(re.fullmatch(r'hf/r01/(?:opening\.json|result\.json|clock(?:-pre)?\.json|hf[ua]01/(?:plan\.json|result\.json|evidence\.json\.gz(?:\.\d{3})?))|ata1/result\.json|(?:h31|hc/r(?:0[1-9]|[1-5][0-9]|60))/(?:opening\.json|result\.json|clock(?:-pre)?\.json|(?:h31|hc)[ua](?:0[1-9]|[1-5][0-9]|60)/(?:plan\.json|result\.json|evidence\.json\.gz(?:\.\d{3})?))',path),'path_scope')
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

VERSIONS={'1.0':'1e2da9ff8bfb803388e8a11055b2a68ebee89d2959298f4f29e5233265fddfb3',
          '1.1':'92a99de708975dc80814ee51ebf30a5570d218e22875632a8bdc36e3c8f718c0',
          '2.2-kind':'dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b'}
LINEAGE='8197bdea2f7aa38ca70995829203d70a5bddf313c8ef20df555b29498779bdae'
def begin_batch(start,end,seed,until):
    global binding,session_batch
    binding=dict(first=start,last=end,previous_sha256=seed,until=until)
    session_batch=None
def verify_pair(rank,result,prior,pin,original,control=False):
    global session_batch
    # Original compact JSON bytes are bound by both replicas. Re-sorting
    # parsed object keys can change integer-keyed maps to lexical order.
    check(pin==sha(original) and pack(document(original))==pack(result),'pair_encoding')
    if sha(pack(result))!=pin:
        emit('wire_order',rank=rank,same_order=(json.dumps(result,separators=(',',':'),allow_nan=False).encode()==original))
    legacy=rank==1 and not control
    check(not control or (rank==1 and prior==HC_R04),'control_only')
    version='1.0' if rank<=22 else '1.1' if rank<=28 else '2.2-kind'
    ns='h31' if legacy else 'hc'
    path=HF_PATH if control else folder(rank)
    revision=HF_REV if control else H31_REV if legacy else HC_REV if rank<=4 else REV
    stem='hf' if control else ns
    pair=PAIRS[rank-1]
    if control:
        check(result['opening_sha256']==HF['opening'] and pin==HF['result'],'control_binding')
    opened=linked(path+'/opening.json',result['opening_sha256'])
    ids=[(stem+k+f'{rank:02d}',s,'trg31-'+ns+'-'+k) for s in pair['order']
         for k in ('u' if s=='PeriodicUniform' else 'a',)]
    for obj,kind in ((opened,'opening'),(result,'result')):
        check(obj['schema']=='trg.aks.'+ns+'.'+kind+'/1' and obj['campaign']=='trg31-'+ns
              and obj['version']=='AKS-3.1-multi' and obj['pair_id']==pair['pair_id']
              and obj['rank']==rank and obj['started']==result['started']
              and [(a['attempt'],a['strategy'],a['namespace']) for a in obj['attempts']]==ids,'rank_identity')
        if not legacy:
            check(obj['predecessor']==dict(prefix=folder(4 if control else rank-1),rank=4 if control else rank-1,sha256=prior,disposition='acquired'),'rank_chain')
            batch=obj['batch']
            check(point(batch['anchor']) and batch==dict(binding,anchor=batch['anchor']) and (session_batch is None or batch==session_batch),'batch_binding')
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
              and state['unit']==pair['pair_id']+'-'+strategy.lower() and state['version_source']==version,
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
                  and plan['version_source']==version and line['protocole_sha256']==VERSIONS[version]
                  and plan['runner_sha256']==('8932d741c18bbca4e7ac66adecd10309d66c0d29f444769e107083ac8d03c1a1' if control else 'd45c04e285676abda4b96df70e61d54584b790d9a620f428c1e29343c2496246')
                  and plan['operator_sha256']==('2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7' if control or rank>=5 else 'b621001d71ef5f8763471735b34376b952d5692209dd841d9dbf73b01d9edae7')
                  and plan['dual_sha256']==('efabcc920272d07cde7559db9a44df7f5e1408d1237f0e84c3205099d614e208' if control else '6e65d10b093ea7707bf91f57edc617524e813485bdb763b7a30af06b97e0bff4')
                  and line['block_position']==i+1 and line['position_source'] in
                  (range(1,148) if rank<=22 else range(148,185) if rank<=28 else range(185,381))
                  and len(plan['lineage_pins'])==120 and sha(pack(plan['lineage_pins']))==LINEAGE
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
    _,raw=replicas('h31/result.json',H31_RESULT)
    verify_pair(1,document(raw),None,H31_RESULT,raw)

    # The reviewed HF pair is a separately pinned side branch, never
    # the source of a lease, a primary result or the next predecessor.
    replicas('hc/r04/result.json',HC_R04)
    begin_batch(1,1,HC_R04,HF['until'])
    _,raw=replicas(HF_PATH+'/result.json',HF['result'])
    verify_pair(1,document(raw),HC_R04,HF['result'],raw,control=True)
    emit('verified_control',credit_420=0,sha256=HF['result'])
    # Before r05 the physical Flux state is HF, but the preceding data
    # batch is HC r02..04 with its own immutable batch deadline.
    replicas(folder(FIRST-4)+'/result.json',SEED)
    prior=SEED
    prior_until=HC_UNTIL if FIRST==5 else substitutions(PREVLOTS['request'])['HC_UNTIL']
    begin_batch(FIRST-3,FIRST-1,SEED,prior_until)
    for rank in range(FIRST-3,FIRST):
        _,data=replicas(folder(rank)+'/result.json')
        pin=sha(data)
        verify_pair(rank,document(data),prior,pin,data)
        prior=pin
    check(prior==PREVIOUS and (FIRST!=5 or prior==HC_R04),'last_result')
    emit('verified_previous',rank=FIRST-1,sha256=prior)

def bindings():
    check(all(re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',x) for x in (START,LIMIT))
          and stamp(LIMIT)-stamp(START)==128*60 and START>='2026-12-30T13:38:11Z'
          and LIMIT<='2026-12-31T12:00:00Z','window_binding')
    check(type(FIRST) is type(LAST) is int and FIRST in (5,20,35,50)
          and type(LOTS) is list and 1<=len(LOTS)<=5 and FIRST+3*(len(LOTS)-1)<=59
          and LAST==min(60,FIRST+3*len(LOTS)-1)
          and all(is_sha(v) and v!='0'*64 for v in (PREVIOUS,SEED))
          and PREVIOUS!=SEED and (FIRST!=5 or (SEED==H31_RESULT and PREVIOUS==HC_R04))
          and LAST==min(60,FIRST+14),'batch_range')
    check(set(HF)=={'opening','result','until','verdict','credit_420','verified_arms'}
          and HF['verdict']=='VERIFIED' and HF['verified_arms']==2 and type(HF['credit_420']) is int
          and HF['credit_420']==0 and is_sha(HF['opening']) and is_sha(HF['result'])
          and len({HF['opening'],HF['result'],HC_R04,H31_RESULT,'0'*64})==5
          and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ',HF['until'])
          and stamp(HC_UNTIL)<stamp(HF['until'])<stamp(LIMIT),'hf_review')
    history=C['history']
    check(type(history) is list and len(history)==4+(FIRST-5)//15
          and all(set(x)=={'name','version','status'} and
                  all(type(x[k]) is str and re.fullmatch('[a-zA-Z0-9._-]{1,128}',x[k]) for k in ('name','version'))
                  and x['status'] in ('Succeeded','Cancelled','Canceled') for x in history)
          and len({x['name'] for x in history})==len(history)
          and sum(x['status']=='Succeeded' for x in history)==len(history)-2,'prior_guard_inventory')
    root,sep,cluster=T.lower().partition('/providers/microsoft.containerservice/managedclusters/')
    check(sep and cluster=='aks-trg31-19d3b7b' and re.fullmatch(
          r'/subscriptions/[0-9a-f-]{36}/resourcegroups/rg-trg31aks-19d3b7b-261229',root)
          and W.lower()==root+'/providers/microsoft.logic/workflows/trg31-hc-guard','scope_binding')
    check(len(C['stores'])==2 and len(set(C['stores']))==2 and
          all(re.fullmatch('[a-z0-9]{3,24}',x) for x in C['stores']),'stores_binding')
    check(all(re.fullmatch('[a-f0-9]{64}',C['prior'][n]) for n in ('opening','result')),'proof_binding')
    check(re.fullmatch(r'oci://[a-z0-9]{5,50}\.azurecr\.io',C['registry'])
          and re.fullmatch('[a-f0-9]{40}',REV) and REV not in (H31_REV,HC_REV,HF_REV)
          and re.fullmatch('sha256:[a-f0-9]{64}',DRIVER)
          and DRIVER not in (H31_DRIVER,HC_DRIVER,HF_DRIVER),'acr_binding')
    registry=C['registry'][6:]
    d=digest(LOTS[0]['request'])
    check(d==HD_BUNDLE,'hd_bundle')
    previous_until=substitutions(PREVLOTS['request'])['HC_UNTIL']
    check(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ',previous_until)
          and previous_until!=LIMIT and (FIRST!=5 or previous_until==HF['until']),'prior_window')
    plans=[(1,1,H31,H31_BUNDLE)]
    plans.append((1,1,PREVLOTS,HF_BUNDLE) if FIRST==5 else (FIRST-3,FIRST-1,PREVLOTS,d))
    plans.extend((i,min(i+2,60),m,d) for i,m in zip(range(FIRST,LAST+1,3),LOTS))
    for lo,hi,group,sha in plans:
        old=group is H31
        control=group is PREVLOTS and FIRST==5
        src='h31' if old else 'hc'
        names=OLD if old else NAMES
        suffix=f'/r{lo:02d}-r{hi:02d}'
        check(set(group)==set(names.values()),'object_keys')
        for name,key in names.items():
            plan=group[key]['properties']
            ns='trg-q1' if key=='request' else name
            expected_source=HF_READER if group is PREVLOTS and FIRST==5 and key=='request' else sha
            check(plan['scope']=='namespace' and plan['namespace']==ns and pinned(plan,expected_source,src+'-bundle')
                  and plan['ociRepository']['repositoryRef']=={'digest':expected_source},'namespace_binding')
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
                    bound=dict(ref,REVISION=HF_REV if control else REV,
                               HC_UNTIL=previous_until if lo<FIRST else LIMIT,
                               P5_IMAGE=registry+'/trg/hc-pilot@'+(HF_DRIVER if control else DRIVER))
                    if not control:
                        bound['HC_PREVIOUS_SHA256']=SEED if lo<FIRST else '__PREVIOUS__'
                    check(sub==bound,'collector_binding')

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


def vacant(lo,hi):
    # A missing read or a partial marker can never authorize a new reader.
    for rank in range(lo,hi+1):
        for kind in ('opening','result'):
            n,_=replicas(f'hc/r{rank:02d}/{kind}.json',optional=True)
            check(n==0,'occupied')
def still_closed(rank,pin):
    _,raw=replicas(folder(rank)+'/result.json',pin)
    r=document(raw)
    check(r['rank']==rank and r['phase']=='close' and r['completed'] is True
          and not r.get('error') and len(r['attempts'])==2,'old_reader')
    for state in r['attempts']:
        parts=linked(folder(rank)+'/'+state['attempt']+'/result.json',state['result_sha256'])
        check(parts['phase']=='acquired' and parts['completed'] is True and not parts.get('error')
              and state==dict(parts,result_sha256=state['result_sha256']),'old_arm')
def headroom():
    return min(cutoff[0]-now(),cutoff[1]-time.monotonic())
def observe():
    cap(guard())
    status=machine()
    check(status[1] not in ('Failed','Canceled','Stopping') and status[0]!='Stopped','power_lost')
    if status==('Running','Succeeded'):ready(int(now()))
    return status
def boot():
    started=time.monotonic()
    while remaining()>30:
        cap(guard())
        state=machine()
        check(state[1] not in ('Failed','Canceled','Stopping'),'provisioning')
        if state==('Running','Succeeded'):
            ready(int(now()))
            if settled(gitops(),PREVLOTS):
                emit('ready',limit=int(min(lease[0],cutoff[0])))
                return
        check(time.monotonic()-started<1200,'startup_timeout')
        pause(10)
    raise ValueError('startup_window')
def open_batch(models,old,lo,hi,pin):
    # The driver applies its own 600 s minimum before each rank. Keep a
    # scheduling margin for the first two ranks, Flux reconciliation and
    # transmission. The hard deadline and inactivity lease always prevail.
    budget=600+335*(hi-lo)
    check(headroom()>budget+240 and remaining()>720,'batch_reserve')
    still_closed(lo-1,pin)
    vacant(lo,hi)
    wait_sync(old,None,45,'prior_inventory')
    check(remaining()>700,'patch_time')
    changes={}
    mixed=dict(models,request=old['request'])
    t=time.monotonic()
    for key in ('adaptive','uniform'):
        update(key,old,models,changes)
    confirmed=None
    while remaining()>605 and time.monotonic()-t<330:
        check(observe()==('Running','Succeeded'),'lost_ready')
        if settled(gitops(),mixed,changes):
            if confirmed is not None and time.monotonic()-confirmed>=9:
                no_p5q()
                still_closed(lo-1,pin)
                vacant(lo,hi)
                check(observe()==('Running','Succeeded'),'lost_ready')
                if not settled(gitops(),mixed,changes):
                    confirmed=None
                    pause(5)
                    continue
                check(headroom()>budget+90 and remaining()>600,'short_window')
                sent=time.monotonic()
                update('request',old,models,changes)
                return changes,sent
            if confirmed is None:confirmed=time.monotonic()
        else:
            confirmed=None
        pause(10)
    raise ValueError('install_window')
def check_opening(rank,prior):
    opened,raw=replicas(folder(rank)+'/opening.json',optional=True)
    if opened:
        r=document(raw)
        check(r['schema']=='trg.aks.hc.opening/1' and r['campaign']=='trg31-hc'
              and r['rank']==rank and r['revision']==REV and r['pair_id']==PAIRS[rank-1]['pair_id']
              and r['predecessor']==dict(prefix=folder(rank-1),rank=rank-1,sha256=prior,disposition='acquired')
              and r['batch']==dict(binding,anchor=r['batch']['anchor']),'reader_binding')
    return opened
def watch(models,changes,sent,lo,hi,prior,prior_at):
    last=None
    rank=lo
    reader_ready=False
    while remaining()>15:
        times=[]
        finished,data=replicas(folder(rank)+'/result.json',optional=True,times=times)
        if finished:
            result=document(data)
            pin=sha(data)
            if result.get('completed') is not True or result.get('error'):
                emit('rank_error',rank=rank,sha256=pin,copies=finished)
                raise ValueError('incomplete_rank')
        if finished==2:
            sealed_at=max(times)
            check(sealed_at>prior_at,'nonprogress')
            verify_pair(rank,result,prior,pin,data)
            check(remaining()>0,'late_proof')
            wait_sync(models,changes,90,'reader_changed')
            emit('receipt',rank=rank,sha256=pin,arms=2,complete=True,sealed=sealed_at,
                 stratum='hg-start-anchored',revision=REV)
            if rank<LAST:renew(sealed_at)
            if rank==hi:
                inspect_all(models)
                return pin,sealed_at
            rank+=1
            prior,prior_at=pin,sealed_at
            emit('progress',rank=rank-1,next_rank=rank,limit=int(min(lease[0],cutoff[0])))
            continue
        opened=check_opening(rank,prior)
        check(observe()==('Running','Succeeded'),'lost_ready')
        state=gitops()
        healthy_now=settled(state,models,changes)
        if healthy_now:reader_ready=True
        elapsed=time.monotonic()-sent
        check(reader_ready or elapsed<300,'reader_timeout')
        check(rank!=lo or opened or elapsed<300,'no_opening')
        reader=state['request']['properties']
        current=(rank,opened,finished,healthy_now,reader['provisioningState'],reader.get('complianceState'))
        if current!=last:
            emit('watch',rank=rank,opened=opened,completed=finished,settled=healthy_now,
                 config=current[4],health=current[5],limit=int(min(lease[0],cutoff[0])))
            last=current
        pause(10)
    raise ValueError('window')
def run():
    no_p5q()
    check(machine()==('Stopped','Succeeded'),'precheck_power')
    check(stamp(START)-660<=now()<stamp(START)+185,'start_window')
    check(settled(gitops(),PREVLOTS) and guard()==stamp(LIMIT),'pre_safety')
    inspect_all(PREVLOTS,initial=True)
    predecessor()
    vacant(1,1)
    vacant(FIRST,LAST)
    early=stamp(START)-now()
    if early>0:
        emit('standby',seconds=int(early))
        time.sleep(early+0.1)
    check(stamp(START)<=now()<stamp(START)+185,'start_window')
    still_closed(FIRST-1,PREVIOUS)
    vacant(1,1)
    vacant(FIRST,LAST)
    no_p5q()
    check(settled(gitops(),PREVLOTS) and machine()==('Stopped','Succeeded'),'post_standby')
    check(guard()==stamp(LIMIT) and stamp(START)<=now()<stamp(START)+185,'startup_time')
    inspect_all(PREVLOTS)
    check(stamp(START)<=now()<stamp(START)+185,'late_start')
    cap(stamp(LIMIT))
    try:
        emit('start',http=arm(T+'/start',method='POST'))
        boot()
        old=PREVLOTS
        prior=PREVIOUS
        prior_at=0
        for lo,template in zip(range(FIRST,LAST+1,3),LOTS):
            hi=min(lo+2,LAST)
            begin_batch(lo,hi,prior,LIMIT)
            models=copy.deepcopy(template)
            substitutions(models['request'])['HC_PREVIOUS_SHA256']=prior
            emit('batch',first=lo,last=hi,previous=prior)
            changes,sent=open_batch(models,old,lo,hi,prior)
            prior,prior_at=watch(models,changes,sent,lo,hi,prior,prior_at)
            old=models
            emit('sealed_batch',first=lo,last=hi,sha256=prior)
    finally:
        close()

try:
    bindings()
    PAIRS=schedule()
    run()
except Exception as x:
    code=str(x) if type(x)==ValueError and re.fullmatch('[a-zA-Z0-9_]{1,60}',str(x)) else type(x).__name__
    import traceback
    emit('halt',reason=code,line=traceback.extract_tb(x.__traceback__)[-1].lineno)
    raise RuntimeError(code) from None
