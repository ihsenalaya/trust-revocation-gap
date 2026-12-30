"""Azure Automation. One ATA installation plus one distinct TCP service pilot.
This file contains no data-plane credentials or cluster kubeconfig.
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
START='2026-12-30T09:41:30Z'
LIMIT='2026-12-30T10:01:30Z'
REV='40bdfae90296a13d3b589f6957e139257f6b3693'
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):raise ValueError("redirect")
opener=urllib.request.build_opener(NoRedirect)
now=time.time
def stamp(x):
    return int(dt.datetime.strptime(x[:19],'%Y-%m-%dT%H:%M:%S').replace(tzinfo=dt.timezone.utc).timestamp())
def check(ok,why):
    if not ok:raise ValueError(why)
def emit(step,**fields):
    print("TRGQ "+json.dumps(dict(at=int(now()),step=step,**fields),sort_keys=True,separators=(',',':')),flush=True)
def request(url,method,headers,payload=None):
    req=urllib.request.Request(url,method=method,headers=headers,data=payload)
    try:
        with opener.open(req,timeout=12) as res:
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
    check(method=='GET' or (method=='POST' and path in (T+'/start',T+'/stop')) or (method=='PUT' and path in (K+'/fluxConfigurations/trg31-p2c01',K+'/fluxConfigurations/trg31-ata1',)),'verb')
    url='https://management.azure.com'+path+'?api-version='+api
    headers={'Authorization':ARM,'Content-Type':'application/json'}
    if method=='PUT' and path in (K+'/fluxConfigurations/trg31-p2c01',K+'/fluxConfigurations/trg31-ata1'):headers['If-None-Match']='*'
    for i in range(3 if method=='GET' else 1):
        try:
            n,_,b=request(url,method,headers,json.dumps(body).encode() if body is not None else (b'' if method=='POST' else None))
            if n in (200,201,202,204):
                if method!='GET':return n
                return json.loads(b)
            if method!='GET' or n not in (408,429,500,502,503,504):raise ValueError('ARM_'+str(n))
        except (urllib.error.URLError,TimeoutError):
            if method!='GET':raise
        time.sleep(2**i)
    raise ValueError('ARM_transport')
def items(path,api):
    raw=arm(path,api)
    check(not raw.get('nextLink'),'page')
    return raw['value']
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
    return min(stamp(LIMIT)+600,m[0]+900) if m else stamp(LIMIT)
BUNDLE='sha256:157989abc4d788f8ae06617af7657bc2c5ca4703899d88c55a701a3f6838a099'
SPLIT='sha256:b5b1d2ab8fe9c15b9ebec5e5f29949898155c4aa82822e2bfefe2672a09eb2dd'
CREATED='2026-12-30T06:37:16.9948482'
def pinned(obj,digest=BUNDLE):
    spec=obj['ociRepository']
    return (obj['sourceKind']=='OCIRepository' and spec['repositoryRef']['digest']==digest and
            spec['url']==C['request']['properties']['ociRepository']['url'] and spec.get('useWorkloadIdentity') is True and
            not spec.get('insecure') and not obj.get('suspend'))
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
    available=(p['provisioningState']=='Succeeded' and x['provisioningState']=='Succeeded' and x.get('complianceState')=='Compliant')
    prior,=[a for a in f if a['name']=='trg31-p2a01']
    previous=prior['properties']
    check(previous['namespace']=='trg-q1' and previous['scope'].lower()=='namespace'
          and pinned(previous,'sha256:6e61f288fd78bbe1ef2932d16659a73180fc6239e212b81797defdfc6eabb5c0') and previous['provisioningState']=='Succeeded','prior_pilot')
    last,=[a for a in f if a['name']=='trg31-p2a02']
    y=last['properties']
    check(y['namespace']=='trg-q1' and y['scope'].lower()=='namespace' and pinned(y,'sha256:4ab166556e5ec25b460b244c8a02992815b19e7a2ed5d87559b3cec730660e63') and y['provisioningState']=='Succeeded','prior_tcp')
    pilot=[a for a in f if a['name'] not in ('trg31-q1','trg31-p2a01','trg31-p2a02')]
    state={}
    for obj in pilot:
        name=obj['name']
        check(name in ('trg31-p2c01','trg31-ata1') and name not in state,'concurrent')
        y=obj['properties']
        plan=C['request' if name=='trg31-p2c01' else 'install']['properties']
        digest=plan['ociRepository']['repositoryRef']['digest']
        check(y['namespace']=='trg-q1' and y['scope'].lower()=='namespace' and pinned(y,digest)
          and set(y['kustomizations'])==set(plan['kustomizations']) and all(not v['prune'] and not v['force']
          and v['path']==plan['kustomizations'][k]['path'] for k,v in y['kustomizations'].items()),'pilot_binding')
        state[name]=(y.get('provisioningState'),y.get('complianceState'))
    return p['provisioningState'],state

def expiry():
    # Only the single new federated credential can be revoked. No AKS access from this identity.
    scope=T.split('/providers/Microsoft.ContainerService/')[0]
    cred=scope+'/providers/Microsoft.ManagedIdentity/userAssignedIdentities/trg31-ata1-bootstrap/federatedIdentityCredentials/ata1'
    url='https://management.azure.com'+cred+'?api-version=2023-01-31'
    for i in range(5):
        h={'Authorization':ARM}
        n,_,b=request(url.split('/ata1?')[0]+'?api-version=2023-01-31','GET',h)
        check(n==200 and not json.loads(b).get('nextLink'),'credential_read')
        entries=json.loads(b)['value']
        if not entries:return True
        check(len(entries)==1 and entries[0]['id'].lower()==cred.lower() and entries[0]['properties']['subject']=='system:serviceaccount:trg-q1:ata1-installer','credential_owner')
        n,_,_=request(url,'DELETE',h)
        check(n in (200,202,204),'credential_remove')
        time.sleep(2+i)
    return False

def sealed(prefix,key):
    check(prefix in ('ata1','p2c01') and key in ('opening','result'),'scope')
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
            check(obj['run_id']=='p2c01' and not obj.get('retry_of') and obj['scope']=='aks-p2c01-signed-tcp' and (key!='opening' or obj['revision']==REV),'revision')
        values.append(hashlib.sha256(b).hexdigest())
    check(len(set(values))<=1,'divergence')
    if len(values)==2 and key=='result':
        if prefix=='ata1':
            r=obj['receipt']
            check(r['ok'] and r['phase']=='established' and r['created'] and r['established'] and r['names_accepted'] and r['dry_run'] and r['json_sha256']=='9bada4c79e5187f3cdc2623246d78fe3231ce7a2ef418a2adcadedcfaa7f187e' and re.fullmatch('[a-f0-9]{64}',r['uid_sha256']),'crd_not_confirmed')
        else:
            emit('receipt',sha256=values[0],parts=len(obj['parts']),complete=obj['completed'],events=obj['events'])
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
def close():
    for i in range(34):
        try:
            state,m=machine()
            if state=='Stopped' and m=='Succeeded':
                emit('stopped')
                return
            if state!='Stopped' and m not in ('Starting','Stopping','Updating') and i%3==0:
                emit('stop',http=arm(T+'/stop',method='POST'))
        except Exception as ex:emit('stop-pending',kind=type(ex).__name__)
        time.sleep(15)
    raise ValueError('stop_unconfirmed')
def vacant(resource):
    check(not sealed(resource,"opening") and not sealed(resource,"result"),'occupied')
def run():
    check(machine()==('Stopped','Succeeded'),'precheck_power')
    predecessor()
    early=stamp(START)-now()
    if 0<early<=360:
        vacant('ata1');vacant('p2c01')
        check(not gitops()[1] and guard()>=stamp(LIMIT),'pre_safety')
        emit('standby',seconds=int(early))
        time.sleep(max(0,stamp(START)-now()+0.1))
    check(stamp(START)<=now()<stamp(START)+185,'start_window')
    check(machine()==('Stopped','Succeeded') and not gitops()[1],'initial_state')
    vacant('ata1');vacant('p2c01')
    check(guard()-now()>750,'startup_time')
    last=None
    sent=0; install=0
    bound=stamp(LIMIT)
    try:
        emit('start',http=arm(T+'/start',method='POST'))
        while now()<bound-12:
            bound=guard()
            p,m=machine()
            e,state=gitops()
            check(m not in ('Failed','Canceled') and e not in ('Deleting','Canceled'),'provisioning')
            ia,ha=state.get('trg31-ata1',(None,None))
            f,h=state.get('trg31-p2c01',(None,None))
            opened=sealed('p2c01','opening') if sent else 0
            finished=sealed('p2c01','result') if sent else 0
            ready=sealed('ata1','result') if install and not sent else (2 if sent else 0)
            x=(p,m,e,ia,ha,ready,f,h,opened,finished,bound)
            if last!=x:
                emit('watch',power=p,operation=m,extension=e,bootstrap=ia,applied=ha,attested=ready,config=f,health=h,opened=opened,completed=finished,limit=bound)
                last=x
            if finished==2:return
            if not install:
                check(not state,'concurrent')
                if (p,m)==('Running','Succeeded') and available and e=='Succeeded':
                    check(bound-now()>485,'bootstrap_time')
                    vacant('ata1')
                    install=now()
                    emit('installer',http=arm(K+'/fluxConfigurations/trg31-ata1',FC,'PUT',C['install']))
                elif now()>stamp(LIMIT)-465:raise ValueError('no_progress')
            elif not sent:
                check(not f and now()-install<410,'install_window')
                if ready==2:
                    if not C.get('revoked'):
                        C['revoked']=expiry()
                        check(C['revoked'],'credential_active')
                        emit('credential_closed')
                    if ia=='Succeeded' and ha=='Compliant':
                        check(bound-now()>400,'short_window')
                        vacant('p2c01')
                        check('trg31-p2c01' not in gitops()[1],'changed')
                        sent=now()
                        emit('flux',http=arm(K+'/fluxConfigurations/trg31-p2c01',FC,'PUT',C['request']))
            elif now()-sent>330 and not opened:raise ValueError('no_opening')
            time.sleep(12 if not sent else 17)
        raise ValueError('window')
    finally:
        close()
try:
    ARM=token("https://management.azure.com/")
    BLOB=token("https://storage.azure.com/")
    try:run()
    finally:
        if not C.get('revoked'):
            check(expiry(),'credential_active')
            emit('credential_closed')
except Exception as x:
    code=str(x) if type(x)==ValueError and re.fullmatch('[a-zA-Z0-9_]{1,60}',str(x)) else type(x).__name__
    import traceback
    emit('halt',reason=code,line=traceback.extract_tb(x.__traceback__)[-1].lineno)
    raise RuntimeError(code) from None
