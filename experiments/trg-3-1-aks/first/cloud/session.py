"""Azure Automation. One AKS management-plane session for the already pinned signed TRG trial.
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
START='2026-12-30T07:19:00Z'
LIMIT='2026-12-30T07:34:00Z'
REV='41e02950117a1a20d9262d3f2f96725760519d2d'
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
    check(method=='GET' or (method=='POST' and path in (T+'/start',T+'/stop')) or (method=='PUT' and path in (K+'/fluxConfigurations/trg31-q1',)),'verb')
    url='https://management.azure.com'+path+'?api-version='+api
    headers={'Authorization':ARM,'Content-Type':'application/json'}
    if method=='PUT' and path==K+'/fluxConfigurations/trg31-q1':headers['If-Match']='*'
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
    q,=f
    check(q['name']=='trg31-q1','prior_name')
    q=arm(K+'/fluxConfigurations/trg31-q1',FC)
    x=q['properties']
    check(q['name']=='trg31-q1' and q['id'].lower()==(K+'/fluxConfigurations/trg31-q1').lower() and
          q['systemData']['createdAt'].startswith(CREATED) and x['scope'].lower()=='namespace' and x['namespace']=='trg-q1','configuration')
    work=x['kustomizations']
    plan=C['request']['properties']
    check(pinned(plan,SPLIT) and work['bench']['path']==plan['kustomizations']['bench']['path']
          and all(not job.get('force') and not job.get('prune') for job in work.values()),'deployment')
    if pinned(x):
        check(set(work)=={'bench'} and x['provisioningState']=='Succeeded','baseline')
        return p['provisioningState'],None,'previous_unapplied'
    check(pinned(x,SPLIT) and set(work)=={'bench','accounts'} and work['bench']['dependsOn']==['accounts']
          and work['accounts']['path']==plan['kustomizations']['accounts']['path'],'source_update')
    return p['provisioningState'],x['provisioningState'],x.get('complianceState')
def pod_role(pod):
    check(isinstance(pod,str),'pod')
    # Match the complete Deployment + ReplicaSet + Pod form.
    match=re.fullmatch(r'(source-controller|notification-controller|helm-controller|kustomize-controller|fluxconfig-agent|fluxconfig-controller)-[a-z0-9]{7,12}-[a-z0-9]{5}',pod)
    return match[1] if match else pod
def capacity(applied,review=False):
    # Physical application is measured in the workload. Here we only require
    # a running namespaced GitOps delivery path on the same live cluster.
    from urllib.parse import urlencode
    t=stamp('2026-12-30T05:54:00Z') if review else now()
    iso=lambda when:time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(when))
    args={'api-version':'2023-10-01','metricnames':'kube_pod_status_ready','interval':'PT1M','aggregation':'Average',
          'top':100,'timespan':iso(t-540)+'/'+iso(t),'$filter':"namespace eq 'flux-system' and pod eq '*' and condition eq 'true'"}
    u='https://management.azure.com'+T+'/providers/Microsoft.Insights/metrics?'+urlencode(args)
    n,h,b=request(u,'GET',{'Authorization':ARM})
    check(n==200,'metrics_'+str(n))
    names={'notification-controller','helm-controller','kustomize-controller','fluxconfig-agent','source-controller','fluxconfig-controller'}
    seen={}
    rows=json.loads(b)['value'][0]['timeseries']
    parsed=set()
    for row in rows:
        md={x['name']['value']:x['value'] for x in row['metadatavalues']}
        role=pod_role(md.get('pod',''))
        if role not in names or md.get('namespace')!='flux-system' or md.get('condition')!='true':continue
        parsed.add(role)
        for obs in row['data']:
            when=stamp(obs['timeStamp'])
            if obs.get('average')==1 and max(stamp(START),t-210,applied)<=when<t:
                seen.setdefault(when,set()).add(role)
    common=[x for x in seen if seen[x]==names]
    if review:
        check(parsed==names,'metrics_schema')
        emit('metrics_reader',rows=len(rows),parsed=len(parsed),live=False)
        return False
    if common:
        emit('delivery_ready',common_minute=max(common),components=len(names))
        return True
    return False
def summary(key):
    check(key in ('opening','result'),'key')
    found=[]
    for a in C['stores']:
        check(re.fullmatch(r'[a-z0-9]{3,24}',a),'store')
        url='https://'+a+'.blob.core.windows.net/trg-qualification-01/q1/'+key+'.json'
        n,h,b=request(url,'GET',{'Authorization':BLOB,'x-ms-version':'2023-11-03','x-ms-date':email.utils.formatdate(usegmt=True)})
        if n==404 and h.get('x-ms-error-code')=='BlobNotFound':continue
        check(n==200 and h.get('x-ms-server-encrypted')=='true','receipt_'+str(n))
        doc=json.loads(b)
        check(doc['scope']=='aks-q1-trg31-signed' and (key!='opening' or doc['revision']==REV),'revision')
        found.append(hashlib.sha256(b).hexdigest())
    check(len(set(found))<=1,'divergence')
    if len(found)==2 and key=='result':
        emit('receipt',sha256=found[0],parts=len(doc['parts']),complete=doc['completed'],events=doc['events'])
    return len(found)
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
def run():
    check(pod_role('source-controller-754b9688ff-hx4d9')=='source-controller' and
          pod_role('source-controller-extra')=='source-controller-extra','suffix')
    check(machine()==('Stopped','Succeeded'),'precheck_power')
    check(capacity(stamp(START),review=True) is False,'stale_window')
    early=stamp(START)-now()
    if 0<early<=360:
        check(machine()==('Stopped','Succeeded'),'pre_state')
        check(not summary('opening') and not summary('result'),'pre_earlier')
        e,f,_=gitops()
        check(e in ('Failed','Succeeded','Creating','Updating') and not f,'pre_existing')
        check(guard()>=stamp(LIMIT),'pre_safety')
        emit('standby',seconds=int(early),extension=e)
        time.sleep(max(0,stamp(START)-now()+0.1))
    check(stamp(START)<=now()<stamp(START)+185,'start_window')
    check(machine()==('Stopped','Succeeded'),'state')
    check(not summary('opening') and not summary('result'),'earlier')
    e,f,_=gitops()
    check(e in ('Failed','Succeeded','Creating','Updating') and not f,'existing')
    check(guard()-now()>660,'startup_time')
    last=None
    sent=0
    available_mark=False
    bound=stamp(LIMIT)
    try:
        emit('start',http=arm(T+'/start',method='POST'))
        while now()<bound-10:
            bound=guard()
            p,m=machine()
            e,f,h=gitops()
            check(m not in ('Failed','Canceled') and e not in ('Deleting','Canceled'),'provisioning')
            if e=='Failed' and (sent or (p,m)==('Running','Succeeded')):raise ValueError('lost_extension')
            if not sent and available and not available_mark:
                emit('digest_source_ready',digest=BUNDLE)
                available_mark=True
            opening=summary('opening') if sent else 0
            finished=summary('result') if sent else 0
            state=(p,m,e,f,h,opening,finished,bound)
            if last!=state:
                emit('watch',power=p,operation=m,extension=e,config=f,health=h,opened=opening,completed=finished,limit=bound)
                last=state
            if finished==2:return
            if f in ('Failed','Canceled') and not opening:raise ValueError('flux_deployment')
            if not sent:
                check(not f,'concurrent')
                if (p,m)==('Running','Succeeded') and available and e in ('Succeeded','Creating','Updating') and bound-now()>420 and capacity(stamp(START)):
                    check(not summary('opening') and not summary('result'),'occupied')
                    check(gitops()[1:] == (None,'previous_unapplied'),'changed')
                    sent=now()
                    emit('flux',http=arm(K+'/fluxConfigurations/trg31-q1',FC,'PUT',C['request']))
                elif now()>stamp(LIMIT)-200 and bound==stamp(LIMIT):raise ValueError('no_progress')
                elif bound>stamp(LIMIT) and bound-now()<=420:raise ValueError('short_window')
            elif now()-sent>420 and not opening:raise ValueError('no_opening')
            time.sleep(18)
        raise ValueError('window')
    finally:close()
try:
    ARM=token("https://management.azure.com/")
    BLOB=token("https://storage.azure.com/")
    run()
except Exception as x:
    code=str(x) if type(x)==ValueError and re.fullmatch('[a-zA-Z0-9_]{1,60}',str(x)) else type(x).__name__
    import traceback
    emit('halt',reason=code,line=traceback.extract_tb(x.__traceback__)[-1].lineno)
    raise RuntimeError(code) from None
