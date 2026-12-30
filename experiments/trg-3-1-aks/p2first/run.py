"""AKS Q1, real inter-node paths. No security-sensitive payload on the data path."""
import gzip, hashlib, http.client, http.server, json, os, queue, secrets, sys, threading, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
import tcp
S=10**9
ROLE=os.environ['ROLE']
UID=os.environ['POD_UID']
ROLES=('client','target','witness')
now=time.monotonic_ns
def pack(x):return json.dumps(x,separators=(',',':'),sort_keys=True,allow_nan=False).encode()
def digest(b):return hashlib.sha256(b).hexdigest()
def need(v,code):
    if not v:raise ValueError(code)
def stamp():return [now(),time.time_ns(),now()]
def host():
    boot=Path('/proc/sys/kernel/random/boot_id').read_bytes().strip()
    ns=os.readlink('/proc/self/ns/time')
    return {'boot':digest(boot),'time_ns':digest(ns.encode()),'uid':digest(UID.encode())}
def clock(n=481):
    v=[stamp()]
    for i in range(1,n):
        due=v[0][0]+i*250_000_000
        while now()<due:time.sleep(max(0,(due-now())/S))
        v.append(stamp())
    return v
def check(v,n,prior=None):
    need(len(v)==n,'clock_count')
    need(all(len(p)==3 and all(type(t)==int for t in p) and p[0]<=p[2] for p in v),'clock_order')
    need(all(200000000<=b[0]-a[0]<=300000000 for a,b in zip(v,v[1:])),'clock_interval')
    need(v[-1][2]-v[0][0]>=(n-1)*250000000,'clock_span')
    u=(prior or [])+v
    span=max(t-a for a,t,b in u)-min(t-b for a,t,b in u)
    need(span<=5000000,'clock_range')
    return span

def rpc(method,path,body=None,timeout=8):
    c=http.client.HTTPConnection('p2-log.trg-q1.svc',8079,timeout=timeout)
    try:
        c.request(method,path,body,headers={'X-Actor':ROLE,'X-UID':UID,'Connection':'close'})
        r=c.getresponse()
        need(r.status==200,"collector")
        return json.loads(r.read(16384))
    finally:c.close()

def producer():
    log=queue.Queue(8192)
    alive=True
    broken=threading.Event()
    def flush():
        i=0
        while alive or not log.empty():
            try:batch=[log.get(timeout=.2)]
            except queue.Empty:continue
            due=now()+180000000
            while len(batch)<120:
                try:batch.append(log.get(timeout=max(0,(due-now())/S)))
                except queue.Empty:break
            raw=pack({'batch':i,'events':batch})
            for trial in range(4):
                try:
                    need(rpc("POST","/append",raw)["ack"]==digest(raw),"ack")
                    break
                except Exception:time.sleep(.35)
            else:broken.set();return
            i+=1
    def wait_for(key,seconds):
        limit=now()+seconds*S
        while now()<limit and not broken.is_set():
            try:
                reply=rpc("GET","/control")
                if reply.get("end"):raise SystemExit(0)
                if key in reply:return reply[key]
            except Exception:pass
            time.sleep(.5)
        raise TimeoutError(key)
    wait_for("ready",335)
    t=threading.Thread(target=flush,daemon=True);t.start()
    def emit(row):
        need(not broken.is_set(),"spool")
        log.put_nowait(row)
    def meta(event,**fields):
        emit(dict(control=event,role=ROLE,instant=stamp(),**fields))
    meta("pre",identity=host(),samples=clock())
    wait_for("observe",120)
    def measure():meta("during",samples=clock(601))
    threading.Thread(target=measure,daemon=True).start()
    try:
        b=wait_for("start",25)
        tcp.exercise(ROLE,UID,b["peers"],emit,b["origin"])
        meta("ended")
        wait_for("finished",220)
    finally:
        alive=False
        t.join(8)
        need(not broken.is_set() and log.empty() and not t.is_alive(),"queue")

def supervisor():
    import dual,fence as policy,assess,verify_subject,subprocess,select
    folder=Path("/evidence/p2a01")
    folder.mkdir(mode=0o700)
    lock=threading.Lock()
    bind={}
    control={}
    batches={r:[] for r in ROLES}
    events=[]
    annotations={}
    local=[]
    position=0
    uploaded=[]
    abort=threading.Event()
    phase="spool"
    def free():
        x=os.statvfs(folder)
        need(x.f_blocks and x.f_bavail/x.f_blocks>.40 and x.f_bavail*x.f_frsize>60*2**30 and
             (not x.f_files or x.f_favail/x.f_files>.40),"capacity")
    def keep(name,raw):
        with (folder/name).open('xb') as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
        fd=os.open(folder,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    def stream(name,row):
        raw=pack(row)
        name=name+'.json'
        keep(name,raw)
        return dual.put('p2a01/'+name,raw)
    def record(label,item):
        with lock:
            value=dict(label=label,at=stamp(),item=item)
            keep('mark-'+str(len(local)),pack(value))
            local.append(value)
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_GET(self):self.call(False)
        def do_POST(self):self.call(True)
        def call(self,post):
            try:
                r=self.headers.get("X-Actor")
                need(r in ROLES and self.headers.get("X-UID")==bind[r]["uid"] and self.client_address[0]==bind[r]["ip"],"peer")
                if post:
                    size=int(self.headers["Content-Length"])
                    need(self.path=="/append" and 0<size<=250000,"length")
                    raw=self.rfile.read(size);value=json.loads(raw)
                    i=value['batch']; rows=value['events']
                    need(type(i)==int and i>=0 and 1<=len(rows)<=120 and all(x.get("role")==r for x in rows),"batch")
                    key=digest(raw)
                    with lock:
                        if i==len(batches[r]):
                            keep(r+"-"+str(i),raw)
                            batches[r].append(key)
                            for x in rows:
                                if 'control' in x:
                                    k=(r,x["control"])
                                    if k in annotations:abort.set()
                                    annotations[k]=x
                                else:events.append(x)
                        else:
                            if i>=len(batches[r]) or batches[r][i]!=key:abort.set();raise ValueError("gap")
                    out=pack(dict(ack=key))
                else:
                    need(self.path=="/control","path")
                    with lock:
                        out=pack(control)
                self.send_response(200);self.send_header('Content-Length',str(len(out)))
                self.end_headers();self.wfile.write(out)
            except Exception:self.send_error(403)
    def flush():
        nonlocal position
        with lock:
            rows=events[position:]
            chunk=pack(dict(first=position,events=rows,marks=local,aux=list(annotations.values()),batches=batches))
        raw=gzip.compress(chunk,mtime=0)
        name='part-%03d.json.gz'%len(uploaded)
        if (folder/name).exists():
            durable=(folder/name).read_bytes()
            prior=json.loads(gzip.decompress(durable))
            need(prior['first']==position and rows[:len(prior['events'])]==prior['events'],'spool_collision')
            raw=durable
            rows=prior['events']
        else:keep(name,raw)
        sha=dual.put('p2a01/'+name,raw)
        position+=len(rows)
        uploaded.append(dict(name=name,sha256=sha,bytes=len(raw),records=len(rows)))
    synced=threading.Event()
    def replica():
        while not synced.wait(15):
            try:free();flush()
            except Exception:abort.set();break
    def wait(fn,seconds):
        until=now()+seconds*S
        while now()<until:
            need(not abort.is_set(),'recording')
            if fn():return
            time.sleep(.04)
        raise TimeoutError(phase)
    def seen(name,role):
        with lock:return any(x['role']==role and x['event']==name for x in reversed(events))
    def report_failure(exc):
        code=exc.code if isinstance(exc,dual.Fault) else str(exc) if isinstance(exc,(ValueError,TimeoutError)) else type(exc).__name__
        return code if code.replace('_','').isalnum() and len(code)<54 else 'internal'
    def close_log():
        synced.set()
        if uploader.is_alive():uploader.join(50)
        need(not uploader.is_alive(),'upload_pending')
        flush()
        if position<len(events):flush()
    f=None;block=None;restore=None
    uploader=threading.Thread(target=replica,daemon=True)
    identity=host()
    result=dict(scope="aks-p2a01-signed-tcp",in_matrix=False,causal="not_established",completed=False)
    try:
        free()
        stream("opening",dict(clock=stamp(),identity=identity,scope=result['scope'],revision=os.environ['REVISION']))
        phase='pod_binding'
        result['discovery']=policy.discovery()
        record('discovery',result['discovery'])
        # Discovery may race image pull. It never writes a policy.
        until=now()+100*S
        while now()<until:
            f=policy.Fence()
            r=f.read()
            if r["ok"] and all(e.get("ready",True) for e in r["events"]):break
            record("not_ready",r)
            time.sleep(3)
        else:raise ValueError(r["reason"])
        record("pre",r)
        bind.update(f.bindings)
        web=http.server.ThreadingHTTPServer(("0.0.0.0",8079),Handler)
        threading.Thread(target=web.serve_forever,daemon=True).start()
        control["ready"]=True
        uploader.start()
        phase='prequalification'
        annotations[('collector','pre')]=dict(role="collector",control="pre",identity=identity,samples=clock())
        wait(lambda:all((r,'pre') in annotations for r in ROLES),15)
        roles=(*ROLES,'collector')
        result["pre_ns"]={r:check(annotations[r,"pre"]["samples"],481) for r in roles}
        for r in ROLES:
            x=annotations[r,"pre"]["identity"]
            need(x["uid"]==digest(bind[r]["uid"].encode()),"uid")
            need((x["boot"]==identity["boot"])==(r=="client"),"placement")
            if r=="client":need(x["time_ns"]==identity["time_ns"],"time_namespace")
        phase='binding'
        image='mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545'
        def subject():
            link=verify_subject.verify(bind['target']['uid'],image)
            record('subject',link)
            need(link.get('ok') is True,'image_or_uid')
        subject()
        phase='appraise'
        dec=subprocess.Popen(['/trg-q1'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,bufsize=0)
        history=[]
        def issue(cmd):
            before=stamp()
            dec.stdin.write((cmd+'\n').encode());dec.stdin.flush()
            need(select.select([dec.stdout],[],[],9)[0],'appraisal_timeout')
            reply=json.loads(dec.stdout.readline(32768))
            after=stamp()
            d=reply['decision']
            record('appraisal',dict(before=before,after=after,command=cmd,**reply))
            need(d['Generation']==len(history)+1 and d['State']==cmd.upper(),'appraisal')
            need(d['Action']==('quarantine' if cmd=='revoked' else ''),'action')
            need(not history or (d['KeyPin']==history[-1]['KeyPin'] and d['Version']>history[-1]['Version']),'generation')
            history.append(d)
            result['decisions']=[x['State'] for x in history]
            return dict(before=before,after=after,command=cmd,**reply)
        issue('trusted')
        phase='baseline'
        def measure():
            v=clock(601)
            with lock:annotations[('collector','during')]=dict(role='collector',control='during',samples=v)
        threading.Thread(target=measure,daemon=True).start()
        control['observe']=True
        origin=time.time_ns()+3*S
        start=now()+origin-time.time_ns()
        control["start"]={"peers":dict(bind),"origin":origin}
        result['origin_utc_ns']=origin
        def at(instant):
            time.sleep(max(0,(instant-now())/S))
            need(not abort.is_set(),'partial_spool')
        for n in (1,5,9):
            at(start+n*S)
            issue('trusted')
        at(start+9750000000)
        with lock:
            base=[x.copy() for x in events if x['event']=='sample' and x['tick']<5]
        need(len(base)==40 and len(set(x['number'] for x in base))==40 and
             all(x['status']=='ok' for x in base),'baseline_failed')
        result['baseline']=len(base)
        phase="revoke"
        subject()
        at(start+10*S)
        revoked=issue('revoked')
        phase="apply"
        try:
            record('intent',dict(action="remove_tcp_permissions"))
            block=f.block();record('block',block)
            need(block['ok'],block['reason'])
            phase='observe'
            start=block["ended"]["hi_ns"]
            for t in range(5,61,5):
                time.sleep(max(0,(start+t*S-now())/S))
                if t<60:
                    r=f.read();record("active",r)
                    need(r["ok"] and r["mode"]=="target","changed")
                need(not abort.is_set(),"partial_spool")
        finally:
            if block and block.get("restore_eligible"):
                phase="reauthorization"
                subject()
                issue('trusted')
                need(dec.wait(timeout=4)==0,'engine_exit')
                phase="restore"
                restore=f.restore();record("restore",restore)
                need(restore['ok'] and restore["mode"]=="disabled","restore")
        phase='replay'
        wait(lambda:all((r,'ended') in annotations for r in ROLES),50)
        wait(lambda:all((r,"during") in annotations for r in roles),65)
        time.sleep(1)
        result["during_ns"]={r:check(annotations[r,"during"]["samples"],601,annotations[r,"pre"]["samples"]) for r in roles}
        control['finished']=True
        time.sleep(2)
        close_log()
        need(not abort.is_set(),'incomplete')
        result['observation']=assess.assess(list(events),origin,revoked,block,restore,{r:digest(bind[r]['uid'].encode()) for r in ROLES})
        result['completed']=True
    except Exception as exc:
        result.update(error=report_failure(exc),phase=phase)
        control["end"]=True
        try:close_log()
        except Exception as e:result["unsealed"]=report_failure(e)
    finally:
        control["end"]=True
        result.update(parts=uploaded,events=len(events),marked=len(local),block=block and block["ok"],restore=restore and restore["ok"])
        try:stream('result',result)
        except Exception as exc:
            print("P2_SEAL_FAILURE",report_failure(exc),flush=True);raise
    print("P2_END",result['completed'],result.get('phase','report'),flush=True)
    return 0 if result["completed"] else 2

if __name__=="__main__":
    try:
        if ROLE=='collector':sys.exit(supervisor())
        producer()
    except Exception as exc:
        print("P2_ABORT",type(exc).__name__,getattr(exc,"code",""),flush=True)
        sys.exit(3)
