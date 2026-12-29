"""WSL-only kind campaign. Cluster ID, service accounts and isolation."""
import json,time,os,signal,re,sys,uuid,subprocess as sp,shutil,contextlib,fcntl,socket,urllib.request,urllib.error,hashlib
import threading
from pathlib import Path
from .p5_source import stamp, checked_id
ROOT=Path(__file__).resolve().parents[1]
C='trg-kind-20261228t1329z-3b4e2d1'
ARCHIVE=Path.home()/"trg-azure"/C
OLD_SHA="aba7dc968b98679e563223a7772ef5d699203fa3bad8c08a7b85fada03a3821d"
BASE=Path.home()/"trg-azure"/"reprise-20261228t1721z-5862ed5"
PRIOR=BASE/"v2.1"/C
FROZEN=BASE/"v2.2"/C
SHA22="dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b"
J22="f754198b9050a893e38096d2d3a8cbddf5aa28c00997b35c4419a1a1ce8ffd82"
PRIOR_SHA="696b9df1f620e74dda8da46137b6fe91560e44a289f7c79dcfd9ac2586e2c69f"
INHERITED=frozenset(("tools/trg","tools/p14-agent"))
def source_path(entry):
    return ((ARCHIVE/"continuation") if entry in INHERITED else ROOT)/entry
LANE=os.environ.get('TRG_LANE','kindnet')
NAME={'p2':'trg-cilium-3b4e2d1','kindnet':'trg-suite-3b4e2d1'}[LANE]
SUFFIX='-p2' if LANE=='p2' else ''
ID_FILE=ROOT/('inventory/cluster-id'+SUFFIX+'.json')
PIN=ROOT/('inventory/endpoint'+SUFFIX+'.json')
NODE_SHA="sha256:4613778f3cfcd10e615029370f5786704559103cf27bef934597ba562b269661"
CTX='kind-'+NAME
KCFG=ROOT/('tmp/kind'+SUFFIX+'.conf')
K=['/usr/local/bin/kubectl','--context',CTX,'--kubeconfig',str(KCFG),'--cache-dir',str(ROOT/'tmp/cache'),'--request-timeout=12s']
L='trg.campaign/id'
J=ROOT/'logs/attempts.jsonl'
def ok(x,why):
    if not x: raise RuntimeError(why)
def write(path,event):
    ok(path.resolve()==path and path.is_relative_to(ROOT),'linked path')
    with path.open('a') as f:
        f.write(json.dumps(event,ensure_ascii=False,separators=(',',':'),allow_nan=False)+'\n')
        f.flush();os.fsync(f.fileno())
def log(tag,**kw):
    d=dict(tag=tag,version="2.5-kind",phase=ROOT.parent.parent.name,campaign=C,host=socket.gethostname(),event=uuid.uuid4().hex,**stamp(),**kw)
    write(J,d)
    print(tag,d['utc'],kw.get('attempt',''),kw.get('status',''),flush=True)
def cmd(args,data=None,timeout=22,allow=()):
    start=stamp()
    try:
        p=sp.run(args,input=data,stdout=sp.PIPE,stderr=sp.PIPE,timeout=timeout)
    except BaseException as ex:
        write(ROOT/'logs/calls.jsonl',dict(cmd=Path(args[0]).name,start=start,end=stamp(),rc=None,error=type(ex).__name__))
        raise
    write(ROOT/'logs/calls.jsonl',dict(cmd=Path(args[0]).name,action=args[len(K)] if args[:len(K)]==K else args[1],start=start,end=stamp(),rc=p.returncode,error=None if not p.returncode else 'subprocess',stderr_digest=hashlib.sha256(p.stderr).hexdigest()))
    if p.returncode and p.returncode not in allow:
        reason=re.findall(rb'(Forbidden|NotFound|AlreadyExists|Invalid|Unauthorized|Connection refused|Timeout|BadRequest|Conflict|not found|unknown flag)',p.stderr)
        raise RuntimeError(f'{Path(args[0]).name} exit {p.returncode} {reason[:3]}')
    return p.stdout
def k(*args,body=None,timeout=22):
    return cmd(K+list(args),None if body is None else json.dumps(body).encode(),timeout)
def get(*args):
    return json.loads(k('get',*args,'-o','json'))
def identity():
    ok(ROOT.parent.name==C and ROOT.name=="continuation" and KCFG.resolve()==KCFG and KCFG.is_file(),'campaign path')
    ident=json.loads(ID_FILE.read_text())
    ok(set(ident)=={NAME+"-"+k for k in ("worker","worker2","control-plane")}|{"system_uid"},"unexpected Docker IDs")
    pin=json.loads(PIN.read_text())
    ok(pin["campaign"]==C and pin["lane"]==LANE and pin["config"]==hashlib.sha256(KCFG.read_bytes()).hexdigest(),"kubeconfig drift")
    conf=json.loads(k("config","view","--minify","-o","json"))
    url=conf["clusters"][0]["cluster"]["server"]
    ok(re.fullmatch(r"https://127[.]0[.]0[.]1:[0-9]+",url) and conf["current-context"]==CTX and
       hashlib.sha256(url.encode()).hexdigest()==pin["server"],"context/server")
    for name,i in ident.items():
        if name=='system_uid': continue
        ok(name.startswith(NAME+'-') and cmd(['docker','inspect','--format','{{.Id}}',name]).decode().strip()==i,'container identity')
        d=json.loads(cmd(["docker","inspect",i]))[0]
        ok(d["Config"]["Labels"]["io.x-k8s.kind.cluster"]==NAME and d["State"]["Running"] and d["Image"]==NODE_SHA,"container labels/image")
    ok(get('ns','kube-system')['metadata']['uid']==ident['system_uid'],'API endpoint')
    v=json.loads(k('version','-o','json'))
    ok(v['clientVersion']['gitVersion']=='v1.36.1' and v['serverVersion']['gitVersion']=='v1.35.0','version drift')
    return ident
def preflight():
    check_space()
    env=json.loads((ROOT/"protocol.yaml").read_bytes())["amendment"]["environment"]
    ok(LANE=="p2" and cmd(["docker","version","--format","{{.Server.Version}}"]).decode().strip()==env["engine"],"engine drift")
    ident=identity()
    nodes=get('nodes')['items']
    validate_nodes(nodes)
    pods=get('pods','-A')['items']
    ok(all(x['metadata']['namespace'] in ['kube-system','local-path-storage'] for x in pods),'residual workload')
    ok(not get('artifacttrustassessments','-A')['items'],'residual ATA')
    ok(not get('namespaces','-l',L+'='+C)['items'],'residual namespace')
    ok(all(x['status']['phase']=='Running' for x in pods),'system health')
    namespaces=get('ns')['items']
    if LANE=="p2":
        from tools.p2_bootstrap import verify_namespaces
        verify_namespaces(namespaces,ident['system_uid'])
    else:
        ok({n['metadata']['name'] for n in namespaces}=={'default','kube-system','kube-public','kube-node-lease','local-path-storage'},'unknown namespace')
    daemonsets={x['metadata']['name'] for x in get('daemonsets','-A')['items']}
    ok(('kindnet' in daemonsets and 'cilium' not in daemonsets) if LANE=='kindnet' else
       ('cilium' in daemonsets and 'kindnet' not in daemonsets),'CNI lane mismatch')
    check_space()
    return ident
def check_space():
    free=shutil.disk_usage('/mnt/c').free//2**20
    mem=int(re.search(r'MemAvailable:\s+([0-9]+)',Path('/proc/meminfo').read_text())[1])//1024
    ok(free>=1200 and mem>=2000,'insufficient storage or memory')
    return free,mem
def validate_nodes(nodes):
    ok({n['metadata']['name'] for n in nodes}=={NAME+'-'+s for s in ['control-plane','worker','worker2']},'node set')
    for n in nodes:
        info=n['status']['nodeInfo']
        ok(info['kubeletVersion']=='v1.35.0' and info['containerRuntimeVersion']=='containerd://2.2.0' and info['kernelVersion']=='6.6.87.2-microsoft-standard-WSL2','runtime drift')
        conditions={c['type']:c['status'] for c in n['status']['conditions']}
        ok(conditions['Ready']=='True' and all(conditions[p]=='False' for p in ['MemoryPressure','PIDPressure','DiskPressure']),'node pressure')
def resources(ns):
    def item(kind,name,api='v1',**kw):
        return dict(kind=kind,apiVersion=api,metadata=dict(name=name,namespace=ns,labels={L:C}),**kw)
    read=['get','list','watch']
    def grant(group,resources,verbs):
        return dict(apiGroups=[group],resources=resources,verbs=verbs)
    rbac='rbac.authorization.k8s.io/v1'
    rules=[grant('',['configmaps','pods'],read),grant('',['pods/eviction'],['create']),grant('',['events'],['create','patch']),
           grant('apps',['deployments'],read+['patch']),grant('trust.trustgap.io',['artifacttrustassessments'],read),
           grant('trust.trustgap.io',['artifacttrustassessments/status'],['get','update','patch'])]
    if LANE=="p2":
        rules.extend([grant("",["pods"],["patch"]),grant("networking.k8s.io",["networkpolicies"],["create"])])
    return [item('ServiceAccount',s,automountServiceAccountToken=False) for s in ('workload','observer')]+[
        item('ResourceQuota','limits',spec={'hard':{'pods':'84','requests.cpu':'700m','requests.memory':'500Mi','limits.cpu':'8500m','limits.memory':'3Gi','persistentvolumeclaims':'0','services.loadbalancers':'0'}}),
        item('Role','trg',rbac,rules=rules),item('RoleBinding','trg',rbac,subjects=[dict(kind='ServiceAccount',name='observer',namespace=ns)],roleRef=dict(kind='Role',name='trg',apiGroup='rbac.authorization.k8s.io'))]
def local(url,data=None):
    with urllib.request.urlopen('http://127.0.0.1:'+url,data=data,timeout=3) as r:
        return r.read()
def await_server(proc,url,test):
    end=time.monotonic()+15
    while time.monotonic()<end:
        ok(proc.poll() is None,'server exited')
        try:
            if test(local(url)): return
        except (OSError,ValueError):pass
        time.sleep(.15)
    raise RuntimeError('server did not start')
def stop(p):
    if p and p.poll() is None:
        p.terminate()
        try:p.wait(6)
        except sp.TimeoutExpired:p.kill();p.wait(4)
@contextlib.contextmanager
def proxy():
    for port in (18770,18771,18772,18773):
        with socket.socket() as sock:ok(sock.connect_ex(('127.0.0.1',port))!=0,'port in use')
    p=sp.Popen(K[:-1]+['proxy','--port=18770','--address=127.0.0.1','--accept-hosts=^127[.]0[.]0[.]1$','--reject-methods=^(DELETE|PATCH|PUT|CONNECT)$','--reject-paths=^.*/(exec|attach|portforward|proxy|secrets|serviceaccounts|token|roles|rolebindings)(/.*)?$'],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    try:
        uid=json.loads(ID_FILE.read_text())['system_uid']
        await_server(p,'18770/api/v1/namespaces/kube-system',lambda data:json.loads(data)['metadata']['uid']==uid)
        yield p
    finally:stop(p)
_op=None
def operator_identity():
    child=_op
    ok(child is not None and child.poll() is None,'controller missing')
    stat=Path('/proc',str(child.pid),'stat').read_text()
    ticks=int(stat.rsplit(')',1)[1].split()[19])
    ok(ticks>0 and child.poll() is None and Path('/proc',str(child.pid),'exe').resolve()==source_path('tools/trg'),'unverified operator identity')
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()+':'+str(child.pid)+':'+str(ticks)
@contextlib.contextmanager
def operator(ns,workers,attempt):
    global _op
    ok(workers in (1,2,4,8),'workers')
    conf=json.loads(k('config','view','--minify','--raw','-o','json'))
    token=k('-n',ns,'create','token','observer','--duration=15m').decode().strip()
    ok(token and len(conf['users'])==1,'token')
    conf['users'][0]['user']={'token':token}
    conf['contexts'][0]['context']['namespace']=ns
    fd=os.memfd_create('trg-identity')
    p=None
    try:
        os.write(fd,json.dumps(conf).encode());os.lseek(fd,0,0)
        env=dict(os.environ,KUBECONFIG='/proc/self/fd/'+str(fd),TRG_NAMESPACE=ns,TRG_TRANSPORT=str(ROOT/'logs'/(attempt+'-transport.jsonl')),
                 TRG_STATUS=str(ROOT/'logs'/(attempt+'-status.jsonl')),TRG_COLLECTOR=str(ROOT/'logs'/(attempt+'-collector.jsonl')))
        with (ROOT/'logs'/(attempt+'-operator.log')).open('xb') as f:
            p=sp.Popen([str(source_path('tools/trg')),'--metrics-bind-address=127.0.0.1:18771','--health-probe-bind-address=127.0.0.1:18772','--max-concurrent-reconciles='+str(workers)],env=env,pass_fds=(fd,),stdout=f,stderr=sp.STDOUT)
            await_server(p,'18772/readyz',lambda data:data.strip()==b'ok')
            _op=p
            identity=operator_identity()
            write(ROOT/'logs/identities.jsonl',dict(attempt=attempt,position='start',identity=identity,**stamp()))
            yield p
            ok(p.poll() is None and identity==operator_identity(),'operator died')
            write(ROOT/'logs/identities.jsonl',dict(attempt=attempt,position='end',identity=identity,**stamp()))
    finally:
        _op=None
        stop(p);os.close(fd)
def cleanup(ns,uid):
    ok(re.fullmatch('trg-[0-9a-f]{12}',ns) and uid,'namespace name')
    old=k('get','ns',ns,'--ignore-not-found','-o','json')
    if not old.strip():return
    m=json.loads(old)['metadata']
    ok(m['uid']==uid and m['labels'][L]==C,'owner mismatch')
    for res in ['pods','deployments','artifacttrustassessments']:
        items=get(res,'-n',ns)['items']
        ok(all(it['metadata']['labels'].get(L)==C for it in items),'unowned workload')
    identity()
    k("delete","--raw=/api/v1/namespaces/"+ns,"-f","-",body=dict(apiVersion="v1",kind="DeleteOptions",preconditions={"uid":uid}))
    end=time.monotonic()+90
    while k('get','ns',ns,'--ignore-not-found','-o','name').strip():
        ok(time.monotonic()<end,'cleanup timeout')
        time.sleep(.6)
    log('clean',namespace=ns,uid=uid)
@contextlib.contextmanager
def watch(px,op,attempt):
    anchor=stamp()
    stop_event=threading.Event()
    def monitor():
        limit=time.monotonic()+450
        while not stop_event.wait(5):
            start=stamp()
            try:
                free,mem=check_space()
                ok(time.monotonic()<limit and px.poll() is None and op.poll() is None,'guard')
                n=json.loads(local('18770/api/v1/nodes'))
                ok(n['kind']=='NodeList' and not n['metadata'].get('continue'),'node inventory')
                validate_nodes(n['items'])
                drift=(start["utc_ns"]-anchor["utc_ns"])-(start["mono_ns"]-anchor["mono_ns"])
                ok(abs(drift)<100_000_000,"clock jump")
                write(ROOT/'logs/monitor.jsonl',dict(attempt=attempt,start=start,end=stamp(),rc=0,free_MiB=free,memory_MiB=mem,ready=len(n['items']),offset_change_ns=drift))
            except BaseException as e:
                if not stop_event.is_set():
                    try: write(ROOT/'logs/monitor.jsonl',dict(attempt=attempt,start=start,end=stamp(),rc=1,error=type(e).__name__))
                    finally:os.kill(os.getpid(),signal.SIGTERM)
                return
    thread=threading.Thread(target=monitor,daemon=True)
    thread.start()
    try:yield
    finally:stop_event.set();thread.join(6)

def prefix():
    records=PRIOR/"continuation/logs/attempts.jsonl"
    proof=json.loads((ROOT.parent/"plans/lineage-2.1.json").read_bytes())
    ok(records.resolve()==records and records.is_file() and proof["protocol"]==PRIOR_SHA,"invalid prior journal")
    blob=records.read_bytes()
    ok(blob and blob.endswith(b"\n") and hashlib.sha256(blob).hexdigest()==proof["journal_sha256"],"prior journal drift")
    return blob
def prefix22():
    f=FROZEN/"continuation/logs/attempts.jsonl"
    raw=f.read_bytes()
    ok(f.resolve()==f and raw.startswith(prefix()) and len(raw)==892952 and
       raw.endswith(b"\n") and hashlib.sha256(raw).hexdigest()==J22,"2.2 prefix drift")
    return raw
D6=Path.home()/"trg-azure"/"docker-20261229t1145z-3989f96"/"v2.3"/C
SHA23="4dd0be4577c777a4eb1dd95a743eb2d54b43efa9a6f60afd3d2dba35f72a9d69"
J23="db764b487671ed0be2f491040227a94dd389706a49b33c32d40b13213d242b30"
def prefix23():
    f=D6/"continuation/logs/attempts.jsonl"
    raw=f.read_bytes()
    ok(f.resolve()==f and raw.startswith(prefix22()) and len(raw)==895315 and
       raw.endswith(b"\n") and hashlib.sha256(raw).hexdigest()==J23,"2.3 prefix drift")
    return raw
P24=Path.home()/"trg-azure"/"phase24-20261229t1448z-4690c29"/"private"/"acquisition"/C
SHA24="2fd05c481bd178bfac200991c5d4d2dbd5d70f70d259ca8aeefeea6895600f87"
J24="be621b10357f3901bd963425cfa86f8230da7503e2187687dcc33fb257211226"
def prefix24():
    f=P24/"continuation/logs/attempts.jsonl"
    raw=f.read_bytes()
    ok(f.resolve()==f and raw.startswith(prefix23()) and len(raw)==897866 and
       raw.endswith(b"\n") and hashlib.sha256(raw).hexdigest()==J24,"2.4 prefix drift")
    return raw
def phase_rows(raw):
    assert_journal(raw)
    return list(map(json.loads,raw[len(prefix24()):].splitlines()))
def assert_journal(raw):
    prior=prefix()
    sealed=prefix24()
    ok(raw.startswith(sealed) and raw.endswith(b"\n"),"journal does not extend sealed 2.2")
    now=hashlib.sha256((ROOT/"protocol.yaml").read_bytes()).hexdigest()
    owned={}
    for part,pin in ((prior,PRIOR_SHA),(prefix22()[len(prior):],SHA22),(prefix23()[len(prefix22()):],SHA23),(sealed[len(prefix23()):],SHA24),(raw[len(sealed):],now)):
        for line in part.splitlines():
            row=json.loads(line)
            ok(row["campaign"]==C,"journal campaign")
            if pin==now:
                ok(row.get("version")=="2.5-kind" and row.get("phase")==ROOT.parent.parent.name,"foreign phase")
                if row["tag"]=="clean":
                    ok(row["uid"] in owned and owned.pop(row["uid"])==row["namespace"],"wrong cleanup")
                else:
                    ok(row["tag"] in ("start","owned","end","replayed","incident") and row.get("lane")=="p2" and row.get("stage") in ("pilot","main"),"non-P2 addition")
                    if row["tag"]=="owned":owned[row["uid"]]=row["namespace"]
            if row["tag"] in ("start","owned","end"):
                ok(row["protocol"]==pin,"journal phase mismatch")
def expected_protocol(row):
    # The only eligible 2.1 attempts are in the sealed prefix.
    seen=json.loads((ROOT.parent/"plans/lineage-2.1.json").read_bytes())["attempts"]
    if row["attempt"] in seen:return PRIOR_SHA
    if row["attempt"] in json.loads((ROOT.parent/"plans/lineage-2.2.json").read_bytes())["attempts"]:return SHA22
    if any(x.get("attempt")==row["attempt"] for x in map(json.loads,prefix23().splitlines())):return SHA23
    if any(x.get("attempt")==row["attempt"] for x in map(json.loads,prefix24().splitlines())):return SHA24
    return hashlib.sha256((ROOT/"protocol.yaml").read_bytes()).hexdigest()
def verify_inputs():
    protocol=ROOT/'protocol.yaml'
    ok(protocol.resolve()==protocol and (ROOT/'inventory/protocol.sha256').read_text().strip()==hashlib.sha256(protocol.read_bytes()).hexdigest(),'protocol drift')
    ok((ROOT.parent/"protocol.yaml").read_bytes()==protocol.read_bytes(),"root protocol drift")
    ok((ROOT.parent.parent/"pin.sha256").read_text().strip()==hashlib.sha256(protocol.read_bytes()).hexdigest(),"external protocol drift")
    current=json.loads(protocol.read_text())
    child=current
    previous24=(P24/"protocol.yaml").read_bytes()
    ok(previous24==(P24/"continuation/protocol.yaml").read_bytes()==(ROOT.parent/"plans/protocol-2.4.yaml").read_bytes()
       and hashlib.sha256(previous24).hexdigest()==SHA24==child['previous_protocol_sha256']==child['amendment']['previous_sha256']
       and child['version']=='2.5-kind' and child['amendment']['phase']==ROOT.parent.parent.name in ('instrument','acquisition')
       and child['amendment']==json.loads((ROOT.parent/'plans/amendment-2.5.json').read_bytes())
       and child['parent_journal_sha256']==J24 and child['parent_journal_bytes']==len(prefix24()),'wrong 2.5 ancestry')
    current=json.loads(previous24)
    ok(all(child[k]==v for k,v in current.items() if k not in ('inputs','support','version','amendment','frozen_utc','parent_journal_sha256','parent_journal_bytes','previous_protocol_sha256'))
       and child["amendment"]["environment"]==current["amendment"]["environment"]
       and set(current["support"])<=set(child["support"]) and set(current["inputs"])<=set(child["inputs"]),"phase drift")
    for group,where in [('inputs',P24/'continuation'),('support',P24)]:
        for name,h in current[group].items():
            f=source_path(name) if group=='inputs' and name in INHERITED else where/name
            ok(f.resolve()==f and hashlib.sha256(f.read_bytes()).hexdigest()==h,'2.4 input drift '+name)
    previous23=(D6/"protocol.yaml").read_bytes()
    ok(previous23==(D6/"continuation/protocol.yaml").read_bytes()==(ROOT.parent/"plans/protocol-2.3.yaml").read_bytes()
       and hashlib.sha256(previous23).hexdigest()==SHA23==current['previous_protocol_sha256']==current['amendment']['previous_sha256']
       and current['version']=='2.4-kind' and current['amendment']['phase']=='acquisition'
       and current['amendment']==json.loads((ROOT.parent/'plans/amendment-2.4.json').read_bytes())
       and current['parent_journal_sha256']==J23 and current['parent_journal_bytes']==len(prefix23()),'wrong 2.4 ancestry')
    frozen=json.loads(previous23)
    ok(all(current[k]==v for k,v in frozen.items() if k not in ('inputs','support','version','amendment','frozen_utc','parent_journal_sha256','parent_journal_bytes','previous_protocol_sha256'))
       and current["amendment"]["environment"]==frozen["amendment"]["environment"]
       and set(frozen["support"])<=set(current["support"]) and set(frozen["inputs"])<=set(current["inputs"]),"plan or environment drift")
    for group,where in [('inputs',D6/'continuation'),('support',D6)]:
        for name,h in frozen[group].items():
            f=source_path(name) if group=='inputs' and name in INHERITED else where/name
            ok(f.resolve()==f and hashlib.sha256(f.read_bytes()).hexdigest()==h,'2.3 input drift '+name)
    old=(ARCHIVE/"protocol.yaml").read_bytes()
    ok(ARCHIVE.resolve()==ARCHIVE and ARCHIVE!=ROOT.parent and
       (ARCHIVE/"continuation/protocol.yaml").read_bytes()==old and
       hashlib.sha256(old).hexdigest()==OLD_SHA and
       frozen["version"]=="2.3-kind" and frozen["campaign"]==C,"wrong ancestry")
    previous=(FROZEN/"protocol.yaml").read_bytes()
    ok(previous==(FROZEN/"continuation/protocol.yaml").read_bytes()==(ROOT.parent/"plans/protocol-2.2.yaml").read_bytes()
       and hashlib.sha256(previous).hexdigest()==SHA22==frozen["previous_protocol_sha256"]==frozen["amendment"]["previous_sha256"],"bad direct parent")
    p22=json.loads(previous)
    ok(p22["version"]=="2.2-kind" and p22["amendment"]==frozen["conditions_22"] and
       all(p22[k]==frozen[k] for k in p22 if k not in ("inputs","support","frozen_utc","version","previous_protocol_sha256","amendment")),"changed plan")
    ok(set(p22["inputs"])<=set(frozen["inputs"]) and set(p22["support"])<=set(frozen["support"]),"missing parent pins")
    oldreg=prefix22()
    ok(frozen["parent_journal_sha256"]==J22 and frozen["parent_journal_bytes"]==len(oldreg),"journal mismatch")
    history=json.loads((ROOT.parent/"plans/lineage-2.2.json").read_bytes())
    ok(history=={"protocol":SHA22,"journal_sha256":J22,"bytes":len(oldreg),"attempts":{
       r["attempt"]:r["status"] for r in map(json.loads,oldreg.splitlines()) if r["tag"]=="end" and r["protocol"]==SHA22}},"history mismatch")
    assert_journal(J.read_bytes())
    direct=(PRIOR/"protocol.yaml").read_bytes()
    ok(PRIOR.resolve()==PRIOR and direct==(PRIOR/"continuation/protocol.yaml").read_bytes()==(ROOT.parent/"plans/protocol-2.1.yaml").read_bytes()
       and hashlib.sha256(direct).hexdigest()==PRIOR_SHA==p22["previous_protocol_sha256"]==p22["amendment"]["previous_sha256"],"bad direct parent")
    parent=json.loads(direct)
    ok(parent["previous_protocol_sha256"]==OLD_SHA and parent["amendment"]==frozen["conditions_21"] and all(parent[k]==frozen[k] for k in ("main","p2","supplementary","code","parent_sha256","seed","total","previous")),"2.1 drift")
    ok(set(parent["inputs"])<=set(frozen["inputs"]) and set(parent["support"])<=set(frozen["support"]),"missing 2.1 inputs")
    prefix()
    prior=json.loads(old)
    ok(all(frozen[k]==prior[k] for k in ("code","parent_sha256","seed","total","previous","main","p2","supplementary")),"frozen plan mismatch")
    ok(set(prior["support"])<=set(frozen["support"]) and set(prior["inputs"])<=set(frozen["inputs"]),"missing pins")
    ok(frozen["amendment"]==json.loads((ROOT.parent/"plans/amendment-2.3.json").read_bytes()),"amendment drift")
    ok((ROOT.parent/"runtime/deps").resolve()==ARCHIVE/"runtime/deps","runtime origin")
    ok(frozen["parent_amendment"]==prior["amendment"],"reference conditions drift")
    frozen=child
    for name in frozen["support"]:
        src=ROOT.parent/name
        ok(src.resolve()==src and hashlib.sha256(src.read_bytes()).hexdigest()==frozen["support"][name],"support drift "+name)
    for path,sha in frozen['inputs'].items():
        p=source_path(path)
        root=ARCHIVE/"continuation" if path in INHERITED else ROOT
        if path in INHERITED:
            ok(prior["inputs"][path]==sha and os.access(p,os.X_OK),"executable changed")
        ok(p.is_relative_to(root) and p.resolve()==p and hashlib.sha256(p.read_bytes()).hexdigest()==sha,'input drift: '+path)

def run(trial,stage,fun):
    preflight()
    ok(trial["exp"]=="p2" and LANE=="p2","P2 only")
    from .p2_replay import require_admission
    require_admission(stage,trial)
    from .gate24 import admitted
    admitted()
    chk=checked_id(trial['id'])
    reg=phase_rows(J.read_bytes())
    previous=[r for r in reg if r.get('trial')==chk and r.get('stage')==stage]
    if any(r['tag']=='end' and r['status'] in ['ok','censored','failed'] for r in previous):return
    verify_inputs()
    if stage in ("main","supplementary","pilot","calibration"):
        ok(not (ROOT/'tmp/PAUSE').exists(),'requested pause')
    attempts=[r for r in previous if r['tag']=='start']
    ok(len(attempts)==len([x for x in previous if x["tag"]=="end"]),"recover interrupted attempt before retry")
    ident=uuid.uuid4().hex[:12]
    ns='trg-'+ident
    attempt=stage+'-'+chk+'-'+ident
    protocol=hashlib.sha256((ROOT/'protocol.yaml').read_bytes()).hexdigest()
    info=dict(lane=LANE,trial=chk,attempt=attempt,namespace=ns,stage=stage,protocol=protocol,plan=trial)
    log('start',**info,retry_of=attempts[-1]['attempt'] if attempts else None,space_MiB=check_space())
    uid=None
    try:
        obj=dict(apiVersion='v1',kind='Namespace',metadata=dict(name=ns,labels={L:C,'trg.campaign/attempt':ident}))
        uid=json.loads(k('create','-f','-','-o','json',body=obj))['metadata']['uid']
        log('owned',**info,uid=uid)
        k('create','-f','-',body=dict(kind='List',apiVersion='v1',items=resources(ns)))
        owned=get("ns",ns)["metadata"]
        ok(owned["uid"]==uid and owned["labels"][L]==C and owned["labels"]["trg.campaign/attempt"]==ident,"namespace ownership")
        quota=get("resourcequota","limits","-n",ns)
        ok(quota["metadata"]["labels"][L]==C and quota["spec"]["hard"]==resources(ns)[2]["spec"]["hard"],"quota drift")
        identity()
        with proxy() as px,operator(ns,trial.get('workers',1),attempt) as op,watch(px,op,attempt):
            import resource
            def snapshot():
                r=resource.getrusage(resource.RUSAGE_SELF)
                return dict(user_s=r.ru_utime,sys_s=r.ru_stime,rss_high_KiB=r.ru_maxrss,
                    monotonic_resolution_s=time.get_clock_info("monotonic").resolution,**stamp())
            initial=snapshot()
            row=fun(campaign=C,attempt=attempt,namespace=ns,kubeconfig=str(KCFG),context=CTX,pilot=stage=='pilot')
            ok(px.poll() is None and op.poll() is None,'instrument failure')
            ok(isinstance(row,dict) and row,'empty runner result')
            final=snapshot()
            from . import outcome
            status=outcome.validate(trial,stage,row,attempt=attempt)
        from .status_join import for_attempt
        linked=for_attempt(ROOT,attempt)
        write(ROOT/'logs'/(attempt+'-joined.jsonl'),dict(links=linked))
        write(ROOT/'logs'/(attempt+'-overhead.jsonl'),dict(start=initial,end=final,
            cpu_self_s=sum(final[k]-initial[k]for k in ("user_s","sys_s")),
            method="manager incl. observers and embedded source; excludes remote workers and operator"))
        write(ROOT/'logs'/(attempt+'-result.jsonl'),row)
        from . import runner
        runner.replay(dict(info,status=status))
        log('end',**info,status=status,space_MiB=check_space())
    except BaseException as e:
        log('end',**info,status='invalid',error=type(e).__name__)
        raise
    finally:
        if uid:cleanup(ns,uid)
def lock():
    f=open(ROOT/'tmp/lock','a')
    fcntl.flock(f,fcntl.LOCK_EX | fcntl.LOCK_NB)
    return f
def activate():
    os.chdir(ROOT)
    os.umask(0o077)
    os.environ['PATH']='/usr/local/bin:'+os.environ['PATH']
    signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
    ok(sys.platform=='linux' and not sys.flags.optimize,'WSL standard Python required')
    return lock()
