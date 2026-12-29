"""Générateur en boucle ouverte, dans un processus distinct."""
import concurrent.futures
import sys
import threading
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import spec as s

class Generator:
    def __init__(self,root,tls):
        self.root=root
        self.plan=s.read(root/'plan.json')
        self.run=self.plan['run']
        self.mode=self.plan['mode']
        self.ctx=s.ssl_client(tls)
        self.j=s.Journal('generator',self.run,s.LOCAL,root/'generator.jsonl')
        self.keep=[None]*4
        self.used=[False]*4
        self.locks=[threading.Lock()for _ in range(4)]
    def request(self,due,rid,kind,index,method,path,body):
        j=self.j
        c=None
        lock=None
        stream=kind=='long'
        keep=kind=='keep'
        stage='dispatch'
        status=None
        pool=None
        port=None
        digest=None
        error=None
        first=None
        wire=None
        j.event('dispatch',id=rid,due_ns=due,client=kind,slot=index,method=method,path=path,body=s.sha(body))
        try:
            if keep:
                lock=self.locks[index]
                if not lock.acquire(False):
                    lock=None
                    raise ValueError('occupied')
                if self.used[index]:
                    c=self.keep[index]
                    s.check(c is not None and c.sock is not None,'keep_closed')
                self.used[index]=True
            if c is None:
                stage='connect'
                c=s.Link('backend'if kind=='witness'else'stable',s.LOCAL,None if kind=='witness'else self.ctx)
                c.connect()
                if keep:self.keep[index]=c
                j.event('connected',id=rid,source_port=c.sock.getsockname()[1],
                        tls=c.sock.version()if c.ctx else None)
            port=c.sock.getsockname()[1]
            stage='send'
            wire=time.monotonic_ns()
            c.request(method,path,body=body,headers=s.headers(self.run,rid,keep))
            j.event('sent',id=rid,wire_ns=wire,source_port=port)
            stage='headers'
            r=c.getresponse()
            first=time.monotonic_ns()
            status=r.status
            pool=r.getheader('X-Trg31-Pool')
            j.event('headers',id=rid,status=status,pool=pool,app=r.getheader('X-Trg31-App'),
                    echo=r.getheader('X-Trg31-Id'),first_ns=first)
            stage='read'
            if stream:
                pieces=[]
                for i in range(s.BEATS):
                    item=r.readline(128)
                    j.event('beat',id=rid,index=i,body=s.sha(item))
                    s.check(item==s.beat(i),'beat')
                    pieces.append(item)
                s.check(not r.read(1),'stream_excess')
                received=b''.join(pieces)
            else:
                received=r.read(4097)
                s.check(len(received)<=4096,'body_size')
            digest=s.sha(received)
            stage='validation'
            s.check(r.getheader('X-Trg31-App')=='shop'and r.getheader('X-Trg31-Id')==rid,'identity')
            s.check(status==200,'http_status')
            if kind!='witness':s.check(pool in s.COLORS,'destination')
            if not stream:
                expected=s.app(method,path,body,rid)[1]
                s.check(expected==received,'content')
            stage='done'
        except Exception as exc:
            error=s.cause(exc)
        finally:
            end=time.monotonic_ns()
            j.event('result',id=rid,status=status,pool=pool,body=digest,stage=stage,cause=error,
                    source_port=port,wire_ns=wire,first_ns=first,end_ns=end)
            if c and not keep:c.close()
            if lock:lock.release()
    def execute(self):
        start=self.plan['start_ns']
        s.check(time.monotonic_ns()<start,'late_generator')
        with concurrent.futures.ThreadPoolExecutor(max_workers=16)as pool:
            jobs=[]
            for due,rid,kind,index,method,path,body in schedule(self.mode,start):
                s.wait_until(due)
                jobs.append(pool.submit(self.request,due,rid,kind,index,method,path,body))
            for job in jobs:job.result()
        for c in self.keep:
            if c:c.close()
        s.wait_until(start+self.plan['duration_s']*s.NS)
        self.j.close()

def schedule(mode,start):
    duration=s.seconds(mode)
    rows=[]
    for n in range(duration*4):
        rows.append((start+n*s.TICK,'M%04d'%n,'new'if n%2==0 else'keep',
                     None if n%2==0 else(n//2)%4,*s.issue(n)))
    for n in range(duration):
        path='/health?bad=1'if mode=='fault'and n==4 else'/health'
        rows.append((start+n*s.NS+125_000_000,'W%03d'%n,'witness',None,'GET',path,b''))
    if mode!='fault':
        rows.append((start+26*s.NS,'L000','long',None,'GET','/stream',b''))
    return sorted(rows)
if __name__=='__main__':
    Generator(*map(Path,sys.argv[1:])).execute()

