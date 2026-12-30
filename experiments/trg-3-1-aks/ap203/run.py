"""AKS trg31-pilot-A-P2, real inter-node paths. No security-sensitive payload on the data path."""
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

def rpc(method,path,body=None,timeout=6):
    c=http.client.HTTPConnection('az-log.trg-q1.svc',8079,timeout=timeout)
    try:
        c.request(method,path,body,headers={'X-Actor':ROLE,'X-UID':UID,'Connection':'close'})
        r=c.getresponse()
        need(r.status==200,"collector")
        return json.loads(r.read(16384))
    finally:c.close()

def offset_rows():
    # One independent socket and one GET per observation. Connect (including
    # name resolution) first. Never reopen or replace an unsuccessful probe.
    rows=[]
    headers={'X-Actor':ROLE,'X-UID':UID,'Connection':'keep-alive'}
    for _ in range(12):
        c=http.client.HTTPConnection('az-log.trg-q1.svc',8079,timeout=6)
        try:
            c.connect()
            c.auto_open=0
            left=stamp()
            c.request('GET','/clock',headers=headers)
            reply=c.getresponse()
            need(reply.status==200 and reply.will_close is False,'clock_reply')
            length=reply.getheader('Content-Length')
            need(isinstance(length,str) and length.isdecimal() and 0<int(length)<=16384,'clock_reply')
            raw=reply.read()
            right=stamp()
            need(len(raw)==int(length),'clock_reply')
            body=json.loads(raw)
            need(type(body) is dict and set(body)=={'stamp'},'clock_reply')
            t=body['stamp']
            need(type(t) is list and len(t)==3 and all(type(x) is int and x>0 for x in t)
                 and t[0]<=t[2],'clock_reply')
            rows.append([left,t,right])
        finally:
            c.close()
        time.sleep(.025)
    return rows

def offset_bounds(rows):
    need(len(rows)==12,'clock_probes')
    lo=max(q[1]-right[1] for left,q,right in rows)
    hi=min(q[1]-left[1] for left,q,right in rows)
    need(all(l[2]<r[0] and l[1]<=r[1] for l,q,r in rows) and -5000000<=lo<=hi<=5000000,'clock_offset')
    return [lo,hi]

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
            for trial in range(120 if ROLE=="target" else 6):
                try:
                    need(rpc("POST","/append",raw)["ack"]==digest(raw),"ack")
                    break
                except Exception:time.sleep(1.25 if ROLE=="target" else .35)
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
    wait_for("ready",370)
    t=threading.Thread(target=flush,daemon=True);t.start()
    def emit(row):
        need(not broken.is_set(),"spool")
        log.put_nowait(row)
    def meta(event,**fields):
        emit(dict(control=event,role=ROLE,instant=stamp(),**fields))
    meta("pre",identity=host(),samples=clock())
    def offset(tag):
        meta(tag,rows=offset_rows())
    def calibrate():
        b=wait_for("cal",125)
        tcp.calibrate(ROLE,UID,b["peers"],emit,b["origin"])
        meta('cal_done')
    offset('preoffset')
    calibrate()
    wait_for("observe",90)
    def measure():meta("during",samples=clock(601))
    threading.Thread(target=measure,daemon=True).start()
    try:
        b=wait_for("start",25)
        need(b["peers"][ROLE]["uid"]==UID and b["origin"]>time.time_ns(),"launch_grant")
        def drift():
            for n in (33,69):
                time.sleep(max(0,(b['origin']+n*S-time.time_ns())/S))
                offset('offset'+str(n))
        if ROLE=='witness':threading.Thread(target=drift,daemon=True).start()
        tcp.exercise(ROLE,UID,b["peers"],emit,b["origin"])
        wait_for('upload',85)
        offset('postoffset')
        meta("ended")
        wait_for("finished",220)
    finally:
        alive=False
        t.join(20)
        need(not broken.is_set() and log.empty() and not t.is_alive(),"queue")

def supervisor():
    import dual,subject,assess,subprocess,select,decisions
    folder=Path("/evidence/ap203")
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
        return dual.put('ap203/'+name,raw)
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
                    need(self.path in ("/control","/clock"),"path")
                    if self.path=="/clock":
                        # Independent of the upload lock. Keep the connection
                        # open until the client has bracketed the complete reply.
                        self.connection.settimeout(6)
                        out=pack(dict(stamp=stamp()))
                    else:
                        with lock:out=pack(control)
                self.send_response(200);self.send_header('Content-Length',str(len(out)))
                if not post and self.path=="/clock":
                    self.send_header('Connection','keep-alive')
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
        sha=dual.put('ap203/'+name,raw)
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
    uploader=threading.Thread(target=replica,daemon=True)
    identity=host()
    result=dict(scope="aks-trg31-A-P2",run_id="ap203",retry_of="ap202",unit="trg31-pilot-A-P2",attempted=False,completed=False)
    source=operator=None
    trace=[]
    web=None
    def skew(key,role):
        need((role,key) in annotations,'clock_probes')
        return offset_bounds(annotations[role,key]['rows'])
    def issue(cmd):
        source.stdin.write((cmd+'\n').encode());source.stdin.flush()
        need(select.select([source.stdout],[],[],10)[0],'source_timeout')
        raw=source.stdout.readline(32768)
        need(raw,'source_exit')
        reply=json.loads(raw)
        record('publication',dict(command=cmd,**reply))
        claim=reply['statement']
        need(reply['key']==claim['signing_key_b64'] and claim['statement']['status'].lower()==cmd,'claim')
        return reply
    def transitions():
        for line in operator.stdout:
            try:ev=json.loads(line)
            except ValueError:continue
            if ev.get('event')=='trg31_decision':
                record('transition',ev)
                trace.append(ev)
    def snap():
        v=subject.snapshot()
        record('snapshot',v)
        return v
    def reached(state,limit,required=True):
        while now()<limit:
            need(operator.poll() is None and source.poll() is None,'controller_exit')
            if trace and trace[-1]['state']==state:
                v=snap()
                if v['state']==state:return v
            time.sleep(.12)
        if required:raise ValueError('missing_'+state)
        return snap()
    def at(t):
        time.sleep(max(0,(t-now())/S))
        need(not abort.is_set(),'partial_spool')
    def endproc(proc):
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:proc.wait(6)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
    srcenv=dict(os.environ,TRG31_BACKEND='A',TRG31_NAMESPACE='trg31-ap203',
        TRG31_WORKLOAD='az-target',TRG31_ASSESSMENT='az-target',
        TRG31_IMAGE='mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545')
    try:
        free()
        stream("opening",dict(clock=stamp(),identity=identity,scope=result['scope'],revision=os.environ['REVISION'],
                              run_id='ap203',retry_of='ap202',unit=result['unit']))
        phase='pod_binding'
        until=now()+95*S
        while True:
            try:
                bind.update(subject.discover())
                break
            except Exception as exc:
                why=report_failure(exc)
                record('not_ready',dict(reason=why))
                if now()>=until:raise
                time.sleep(3)
        record('binding',{r:digest(b['uid'].encode()) for r,b in bind.items()})
        record('initial', subject.snapshot())
        web=http.server.ThreadingHTTPServer(("0.0.0.0",8079),Handler)
        threading.Thread(target=web.serve_forever,daemon=True).start()
        control["ready"]=True
        uploader.start()
        phase='prequalification'
        annotations[('collector','pre')]=dict(role="collector",control="pre",identity=identity,samples=clock())
        wait(lambda:all((r,'preoffset') in annotations for r in ROLES),24)
        roles=(*ROLES,'collector')
        result["pre_ns"]={r:check(annotations[r,"pre"]["samples"],481) for r in roles}
        result['offsets']={r:skew('preoffset',r) for r in ROLES}
        for r in ROLES:
            x=annotations[r,"pre"]["identity"]
            need(x["uid"]==digest(bind[r]["uid"].encode()),"uid")
            need((x["boot"]==identity["boot"])==(r=="client"),"placement")
            if r=="client":need(x["time_ns"]==identity["time_ns"],"time_namespace")
        a,z=[annotations[r,"pre"]["identity"] for r in ('witness','target')]
        need(all(a[k]==z[k] for k in ('boot','time_ns')),'node_one')
        phase='calibration'
        control["cal"]=dict(peers=dict(bind),origin=time.time_ns()+3*S)
        wait(lambda:all((r,'cal_done') in annotations for r in ROLES),18)
        warm=sorted((x for x in events if x['event']=='sample' and x.get('calibration')),key=lambda x:x['number'])
        outcome=[x["number"] for x in warm if x['status']!='ok']
        result['calibration']=dict(rows=len(warm),exceptions=outcome)
        need([s['number'] for s in warm]==list(range(1,97)) and outcome==[81] and warm[80]['status']=='invalid','calibration')
        phase='controller'
        source=subprocess.Popen(['/trg-source'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,env=srcenv,cwd=folder,bufsize=0)
        issue('trusted')
        operator=subprocess.Popen(['/trg-a','--leader-elect=false','--max-concurrent-reconciles=1',
            '--metrics-bind-address=127.0.0.1:8080','--health-probe-bind-address=127.0.0.1:8081'],
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=srcenv,cwd=folder,bufsize=0)
        reader=threading.Thread(target=transitions,daemon=True)
        reader.start()
        v=reached('TRUSTED',now()+35*S)
        with lock:
            unique=decisions.group(list(local),initial=True)
        need(not v['policy'] and not v['label'] and len(unique)==1 and unique[0]['state']=='TRUSTED','initial_state')
        result['attempted']=True
        phase="baseline"
        def measure():
            v=clock(601)
            with lock:annotations[('collector','during')]=dict(role='collector',control='during',samples=v)
        threading.Thread(target=measure,daemon=True).start()
        control['observe']=True
        origin=time.time_ns()+3*S
        start=now()+origin-time.time_ns()
        control["start"]={"peers":dict(bind),"origin":origin}
        result['origin_utc_ns']=origin
        record('start',dict(unit=result['unit'],run='ap203',origin=origin))
        at(start+9*S)
        with lock:
            base=[x.copy() for x in events if x['event']=='sample' and not x.get('calibration') and x['tick']<5]
        need(len(base)==40 and len(set(x['number'] for x in base))==40 and
             all(x['status']=='ok' for x in base),'baseline_failed')
        result['baseline']=len(base)
        phase="revoke"
        at(start+10*S)
        issue('revoked')
        phase="observe"
        v=reached('REVOKED',start+19*S,False)
        result["quarantine"]=dict(state=v['state'],policy=v['policy'],label=v['label'])
        for second in range(20,80,5):
            at(start+second*S)
            snap()
        phase="reauthorization"
        at(start+80*S)
        issue('trusted')
        v=reached('TRUSTED',start+83*S,False)
        result["grant"]=dict(state=v['state'],policy=v['policy'],label=v['label'])
        for second in (85,92,100,105):
            at(start+second*S)
            v=snap()
        result["residual"]=dict(state=v['state'],policy=v['policy'],label=v['label'])
        phase="log_return"
        record("telemetry_only",subject.release_log())
        control['upload']=True
        wait(lambda:all((r,'ended') in annotations for r in ROLES),75)
        phase="close"
        wait(lambda:all((r,"during") in annotations for r in roles),70)
        result["during_ns"]={r:check(annotations[r,"during"]["samples"],601,annotations[r,"pre"]["samples"]) for r in roles}
        for k,r in [('offset33','witness'),('offset69','witness')]+[('postoffset',r) for r in ROLES]:
            result['offsets'][r+'_'+k]=skew(k,r)
        need(all(p.poll() is None for p in (operator,source)),'unexpected_exit')
        endproc(operator)
        reader.join(4)
        need(not reader.is_alive(),'trace_join')
        result["states"]=[e["state"] for e in trace]
        control["finished"]=True
        time.sleep(2)
        close_log()
        need(not abort.is_set(),'incomplete')
        phase='replay'
        result['observation']=assess.assess(list(events),list(local),list(annotations.values()))
        result['completed']=True
    except Exception as exc:
        result.update(error=report_failure(exc),phase=phase)
        control["end"]=True
        try:close_log()
        except Exception as e:result["unsealed"]=report_failure(e)
    finally:
        endproc(operator);endproc(source)
        control["end"]=True
        if web:web.shutdown()
        result.update(parts=uploaded,events=len(events),marked=len(local))
        stream('result',result)
    print("AP_END",result['completed'],result.get('phase','report'),flush=True)
    return 0 if result["completed"] else 2

if __name__=="__main__":
    try:
        if ROLE=='collector':sys.exit(supervisor())
        producer()
    except Exception as exc:
        print("AP_ABORT",type(exc).__name__,getattr(exc,"code",""),flush=True)
        sys.exit(3)
    finally:
        if ROLE=='target':threading.Event().wait()
