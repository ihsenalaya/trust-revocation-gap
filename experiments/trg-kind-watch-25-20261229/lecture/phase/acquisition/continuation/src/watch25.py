"""Final Kubernetes watch segment and durable eight-stream evidence. Times in ns."""
import hashlib,json,os,threading,time
from concurrent.futures import wait
KEYS=('policies','cnp','ccnp','pods','deployments','replicasets','ata','ceps')
NS=10**9
def need(test,why):
    if not test:raise ValueError(why)
class WatchStop(threading.Event):
    def set(self):
        need(not self.is_set(),'duplicate stop')
        self.boundary=time.time_ns()
        self.signal=time.time_ns()
        self.monotonic=time.monotonic_ns()
        super().set()
def verify_segments(parts,version,boundary,signal):
    need(parts and type(boundary)is int and type(signal)is int and 0<boundary<=signal,'invalid boundary')
    need(isinstance(version,str) and version,'missing initial opaque version')
    seen=set()
    through=0
    for i,r in enumerate(parts):
        last=i==len(parts)-1
        a,b=r['start_ns'],r['end_ns']
        need(r['seq']==i and r['rv']==version and r['rc']==0 and 'error' not in r,'watch gap or error')
        need(type(a)is int and type(b)is int and through<=a<b and
             4*NS<=r['duration_ns']<=12*NS and abs(b-a-r['duration_ns'])<=5_000_000,'abnormal watch duration')
        need(r['final'] is last and r['signal_ns']==(signal if last else None),'final segment missing')
        if last:need(signal<=a and b>boundary,'insufficient final coverage')
        need(type(r['events'])is list,'lost event stream')
        for ev in r['events']:
            typ=ev['type']
            need(typ in ('ADDED','DELETED','MODIFIED','BOOKMARK'),'watch error')
            m=ev['object']['metadata']
            v=m['resourceVersion']
            need(isinstance(v,str) and v,'missing opaque version')
            if typ!='BOOKMARK':
                key=(m['uid'],v)
                need(key not in seen and m['uid'],'duplicate event')
                seen.add(key)
            version=v
        through=b
    return dict(segments=len(parts),events=len(seen),margin_ns=through-boundary,last_start_ns=a-signal)
def finish(jobs,stop):
    remaining=30-(time.monotonic_ns()-stop.monotonic)/NS
    need(remaining>0 and not wait(jobs,timeout=remaining).not_done,'worker deadline')
    for job in jobs:job.result()
    return time.time_ns()
def prove(path,data):
    signal=data['signal_ns']
    joined=data['watch_join_ns']
    need(signal<=joined<=signal+30*NS,'watch join deadline')
    result={}
    for k in KEYS:
        first=data['cep_before'] if k=='ceps' else data['empty'if k in KEYS[:3] else 'before'][k]
        f=path/('watch-'+k+'.jsonl')
        need(f.is_file() and f.resolve()==f,'missing watch')
        raw=f.read_bytes()
        need(raw.endswith(b'\n'),'truncated watch')
        parts=list(map(json.loads,raw.splitlines()))
        r=verify_segments(parts,first['metadata']['resourceVersion'],data['stop_ns'],signal)
        need(parts[-1]['end_ns']<=joined,'unjoined watch')
        result[k]=dict(r,sha256=hashlib.sha256(raw).hexdigest())
    return result
def durable_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
