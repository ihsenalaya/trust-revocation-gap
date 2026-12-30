"""Azure Automation h31-once. First historical_31 P5 pair, with HQ01 cancelled before launch.

The uploader injects one private base64 JSON binding. start and limit are UTC
seconds selected before publication, not relative to the runbook invocation.
This job admits one h31 collector, never replays a result and stops on a seal
even for incomplete acquisitions. Scientific admissibility is assessed offline.
"""
import base64, datetime as dt, email.utils, hashlib, json, os, re, time, urllib.error, urllib.request
C=json.loads(base64.b64decode("__ARM_BINDINGS__"))
T=C['target']
W=C['guard']
K=T+'/providers/Microsoft.KubernetesConfiguration'
AK='2026-03-01'
LA='2019-05-01'
FC='2025-04-01'
EX='2025-03-01'
START=C['start']
LIMIT=C['limit']
REV=C['request']['properties']['kustomizations']['collector']['postBuild']['substitute']['REVISION']
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):raise ValueError("redirect")
opener=urllib.request.build_opener(NoRedirect)
now=time.time
cutoff=None
def remaining():
    if cutoff is None:return 12
    left=min(cutoff[0]-now(),cutoff[1]-time.monotonic())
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
def request(url,method,headers,payload=None):
    req=urllib.request.Request(url,method=method,headers=headers,data=payload)
    try:
        with opener.open(req,timeout=min(12,remaining())) as res:
            b=res.read(4194305)
            check(len(b)<=4194304,'bound')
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
    check(method=='GET' or (method=='POST' and path in (T+'/start',T+'/stop')) or (method=='PUT' and path in (K+'/fluxConfigurations/trg31-h31-read',K+'/fluxConfigurations/trg31-h31-u',K+'/fluxConfigurations/trg31-h31-a',)),'verb')
    url='https://management.azure.com'+path+'?api-version='+api
    headers={'Authorization':ARM,'Content-Type':'application/json'}
    if method=='PUT' and path in (K+'/fluxConfigurations/trg31-h31-read',K+'/fluxConfigurations/trg31-h31-u',K+'/fluxConfigurations/trg31-h31-a'):headers['If-None-Match']='*'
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
    return min(stamp(LIMIT),m[0]+900) if m else stamp(LIMIT)
BUNDLE='sha256:157989abc4d788f8ae06617af7657bc2c5ca4703899d88c55a701a3f6838a099'
SPLIT='sha256:b5b1d2ab8fe9c15b9ebec5e5f29949898155c4aa82822e2bfefe2672a09eb2dd'
CREATED='2026-12-30T06:37:16.9948482'

NAMES={'trg31-h31-u':'uniform','trg31-h31-a':'adaptive','trg31-h31-read':'request'}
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
    for obj in pilot:
        name=obj['name']
        check(name in ('trg31-h31-u','trg31-h31-a','trg31-h31-read') and name not in state,'concurrent')
        y=obj['properties']
        plan=C[NAMES[name]]['properties']
        digest=plan['ociRepository']['repositoryRef']['digest']
        check(y['namespace']==plan['namespace'] and y['scope'].lower()=='namespace' and pinned(y,digest,'h31-bundle')
          and set(y['kustomizations'])==set(plan['kustomizations']) and all(not v['prune'] and not v['force']
          and v['path']==plan['kustomizations'][k]['path'] and (v.get('dependsOn') or [])==(plan['kustomizations'][k].get('dependsOn') or []) for k,v in y['kustomizations'].items()),'pilot_binding')
        for k,sub in plan['kustomizations'].items():
            live=y['kustomizations'][k]
            check(bool(live.get('wait'))==sub['wait'] and (live.get('postBuild') or {}).get('substitute',{})==(sub.get('postBuild') or {}).get('substitute',{}) and
                  not (live.get('postBuild') or {}).get('substituteFrom'),'substitutions')
        check(y.get('provisioningState') not in ('Failed','Deleting','Canceled'),'flux_failed')
        if y.get('complianceState')=='Compliant':
            check(y.get('sourceSyncedCommitId')==digest,'flux_revision')
        state[name]=(y.get('provisioningState'),y.get('complianceState'))
    return p['provisioningState'],state

def sealed(prefix,key):
    check(prefix in ('ata1','h31') and key in ('opening','result'),'scope')
    values=[]
    for store in C['stores']:
        check(re.fullmatch(r'[a-z0-9]{3,24}',store),'account')
        u='https://'+store+'.blob.core.windows.net/trg-qualification-01/'+prefix+'/'+key+'.json'
        n,h,b=request(u,'GET',{'Authorization':BLOB,'x-ms-version':'2023-11-03','x-ms-date':email.utils.formatdate(usegmt=True)})
        if n==404 and h.get('x-ms-error-code')=='BlobNotFound':continue
        check(n==200 and h.get('x-ms-server-encrypted')=='true','receipt_'+str(n))
        obj=json.loads(b)
        if prefix=='ata1':
            check(obj['scope']=='ata1' and obj['revision']=='99200d8cb23879fb1824ec1b38c75fe722ae487f' and obj['yaml_sha256']=='47fe2d0ec503eaa89a057fa280cb4b7ece9ca0dad7974590baf242c65a93b0fe','bootstrap_pin')
        else:
            check(obj['schema']=='trg.aks.h31.'+key+'/1' and obj['campaign']=='trg31-h31'
                  and obj['version']=='AKS-3.1-multi' and obj['pair_id']=='p5v3-120-07' and obj['rank']==1
                  and [(r['attempt'],r['strategy'],r['namespace']) for r in obj['attempts']]==[
                      ('h31a01','Adaptive','trg31-h31-a'),('h31u01','PeriodicUniform','trg31-h31-u')]
                  and (key!='opening' or obj['revision']==REV),'revision')
        values.append(hashlib.sha256(b).hexdigest())
    check(len(set(values))<=1,'divergence')
    if len(values)==2 and prefix=='h31' and key=='opening':
        global opening_sha
        check(opening_sha in (None,values[0]),'opening_changed')
        opening_sha=values[0]
    if len(values)==2 and key=='result':
        if prefix=='ata1':
            r=obj['receipt']
            check(r['ok'] and r['phase']=='established' and r['created'] and r['established'] and r['names_accepted'] and r['dry_run'] and r['json_sha256']=='9bada4c79e5187f3cdc2623246d78fe3231ce7a2ef418a2adcadedcfaa7f187e' and re.fullmatch('[a-f0-9]{64}',r['uid_sha256']),'crd_not_confirmed')
        else:
            check(opening_sha and obj['opening_sha256']==opening_sha,'unlinked_seal')
            if obj['completed'] is True:
                check(all(r['completed'] is True and r['attempted'] is True and r['archive_verified'] is True
                          and r['unit']=='p5v3-120-07-'+r['strategy'].lower() and r['version_source']=='1.0'
                          for r in obj['attempts']),'incomplete_arms')
            emit('receipt',sha256=values[0],arms=sum(r['completed'] is True for r in obj['attempts']),complete=obj['completed'] is True)
    return len(values)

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
    check(sealed('ata1','result')==2,'missing_crd')
opening_sha=None
def bindings():
    check(all(re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',x) for x in (START,LIMIT))
          and stamp(LIMIT)-stamp(START)==26*60,'window_binding')
    root,sep,cluster=T.lower().partition('/providers/microsoft.containerservice/managedclusters/')
    check(sep and cluster=='aks-trg31-19d3b7b' and re.fullmatch(
          r'/subscriptions/[0-9a-f-]{36}/resourcegroups/rg-trg31aks-19d3b7b-261229',root)
          and W.lower()==root+'/providers/microsoft.logic/workflows/trg31-h31-guard','scope_binding')
    check(len(C['stores'])==2 and len(set(C['stores']))==2 and
          all(re.fullmatch('[a-z0-9]{3,24}',x) for x in C['stores']),'stores_binding')
    check(all(re.fullmatch('[a-f0-9]{64}',C['prior'][n]) for n in ('opening','result')),'proof_binding')
    check(re.fullmatch(r'oci://[a-z0-9]{5,50}\.azurecr\.io',C['registry'])
          and re.fullmatch('[a-f0-9]{40}',REV),'acr_binding')
    registry=C['registry'][6:]
    d=C['request']['properties']['ociRepository']['repositoryRef']['digest']
    check(re.fullmatch('sha256:[a-f0-9]{64}',d) and d!='sha256:5a24c4cb1dc83806542079f54a3e550f86f9a71eb71fdd2c3fe6e927a774c286','digest_binding')
    for name,key in NAMES.items():
        plan=C[key]['properties']
        ns='trg-q1' if key=='request' else name
        check(plan['scope']=='namespace' and plan['namespace']==ns and pinned(plan,d,'h31-bundle')
              and plan['ociRepository']['repositoryRef']=={'digest':d},'namespace_binding')
        ks=plan['kustomizations']
        check(set(ks)==({'collector'} if key=='request' else {'bench','accounts'}),'resource_binding')
        for part,spec in ks.items():
            path='./experiments/trg-3-1-aks/h31/'+ns+('' if part=='collector' else '/'+part)
            check(spec['path']==path and spec['prune'] is False and spec['force'] is False
                  and spec['wait']==(part=='accounts')
                  and spec.get('dependsOn',[])==(['accounts'] if part=='bench' else []),'path_binding')
            post=spec.get('postBuild',{})
            check(not post.get('substituteFrom'),'substitution_binding')
            sub=post.get('substitute',{})
            if part=='collector':
                check(set(sub)=={'REGISTRY','P5_IMAGE','REVISION','TRG_PRIMARY','TRG_SECONDARY',
                      'TRG_PRIMARY_CLIENT_ID','TRG_SECONDARY_CLIENT_ID','AZURE_TENANT_ID'}
                      and sub['REGISTRY']==registry and {sub['TRG_PRIMARY'],sub['TRG_SECONDARY']}==set(C['stores'])
                      and re.fullmatch(re.escape(registry)+'/trg/h31-pilot@sha256:[a-f0-9]{64}',sub['P5_IMAGE']),'collector_binding')
            else:
                check(sub==({'REGISTRY':registry} if part=='bench' else {}),'workload_binding')

def close():
    # Bound confirmation separately. No workload request is permitted here.
    global cutoff
    cutoff=min(now(),cutoff[0])+480,min(time.monotonic(),cutoff[1])+480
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
    check(not sealed('h31','opening') and not sealed('h31','result'),'occupied')

def run():
    no_p5q()
    check(machine()==('Stopped','Succeeded'),'precheck_power')
    predecessor()
    early=stamp(START)-now()
    if 0<early<=660:
        vacant()
        check(not gitops()[1] and guard()==stamp(LIMIT),'pre_safety')
        emit('standby',seconds=int(early))
        time.sleep(max(0,stamp(START)-now()+0.1))
    check(stamp(START)<=now()<stamp(START)+185,'start_window')
    check(machine()==('Stopped','Succeeded') and not gitops()[1],'initial_state')
    vacant()
    predecessor()
    no_p5q()
    check(not gitops()[1] and available and machine()==('Stopped','Succeeded'),'post_standby')
    check(guard()==stamp(LIMIT) and stamp(START)<=now()<stamp(START)+185,'startup_time')
    last=None
    sent=install=None
    cap(stamp(LIMIT))
    try:
        emit('start',http=arm(T+'/start',method='POST'))
        while remaining()>12:
            cap(guard())
            p,m=machine()
            if (p,m)==('Running','Succeeded'):
                # Use the earliest of our own observation and the independent Mark.
                cap(int(now())+900)
            e,state=gitops()
            check(m not in ('Failed','Canceled') and e not in ('Deleting','Canceled'),'provisioning')
            ia,ha=state.get('trg31-h31-u',(None,None))
            ib,hb=state.get('trg31-h31-a',(None,None))
            f,h=state.get('trg31-h31-read',(None,None))
            opened=sealed('h31','opening') if sent is not None else 0
            finished=sealed('h31','result') if sent is not None else 0
            x=(p,m,e,ia,ha,ib,hb,f,h,opened,finished,cutoff[0])
            if last!=x:
                emit('watch',power=p,operation=m,extension=e,objects=[ia,ib],applied=[ha,hb],config=f,health=h,opened=opened,completed=finished,limit=cutoff[0])
                last=x
            if finished==2:
                check(opened==2,'missing_opening')
                return
            if install is None:
                check(not state,'concurrent')
                if (p,m)==('Running','Succeeded') and available and e=='Succeeded':
                    vacant()
                    check(remaining()>700,'bootstrap_time')
                    install=time.monotonic()
                    emit('adaptive',http=arm(K+'/fluxConfigurations/trg31-h31-a',FC,'PUT',C['adaptive']))
                    emit('uniform',http=arm(K+'/fluxConfigurations/trg31-h31-u',FC,'PUT',C['uniform']))
                elif remaining()<=700:raise ValueError('no_progress')
            elif sent is None:
                check('trg31-h31-read' not in state and time.monotonic()-install<360,'install_window')
                if ia==ib=='Succeeded' and ha==hb=='Compliant':
                    no_p5q()
                    vacant()
                    check(gitops()[1]=={'trg31-h31-u':('Succeeded','Compliant'),'trg31-h31-a':('Succeeded','Compliant')}
                          and available and machine()==('Running','Succeeded'),'changed')
                    cap(guard())
                    check(remaining()>575,'short_window')
                    sent=time.monotonic()
                    emit('flux',http=arm(K+'/fluxConfigurations/trg31-h31-read',FC,'PUT',C['request']))
            elif time.monotonic()-sent>300 and not opened:raise ValueError('no_opening')
            pause(10 if sent is None else 14)
        raise ValueError('window')
    finally:
        close()

try:
    bindings()
    BLOB=token("https://storage.azure.com/")
    ARM=token("https://management.azure.com/")
    run()
except Exception as x:
    code=str(x) if type(x)==ValueError and re.fullmatch('[a-zA-Z0-9_]{1,60}',str(x)) else type(x).__name__
    import traceback
    emit('halt',reason=code,line=traceback.extract_tb(x.__traceback__)[-1].lineno)
    raise RuntimeError(code) from None
