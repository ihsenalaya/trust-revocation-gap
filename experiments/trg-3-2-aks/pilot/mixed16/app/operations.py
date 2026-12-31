"""Laboratory operation gate. Both peers share one Linux boot. No runtime network access here."""
import base64, ctypes as C, os, threading, time
from pathlib import Path
from evidence import parse, sha, need, TIMEOUT

# OpenSSL 3 as shipped in the pinned Linux probe. Pure Ed25519, detached.
lib = C.CDLL("libcrypto.so.3")
P, S = C.c_void_p, C.c_size_t
def api(name, result, *args):
    f = getattr(lib, name)
    f.argtypes, f.restype = list(args), result
    return f

make = api("EVP_PKEY_new_raw_public_key_ex", P, P, C.c_char_p, C.c_char_p, P, S)
destroy = api("EVP_PKEY_free", None, P)
new = api("EVP_MD_CTX_new", P)
drop = api("EVP_MD_CTX_free", None, P)
init = api("EVP_DigestVerifyInit", C.c_int, P, P, P, P, P)
verify = api("EVP_DigestVerify", C.c_int, P, P, S, P, S)

def check(key, payload, sig):
    if len(key)!=32 or len(sig)!=64:
        return False
    k = make(None,b"ED25519",None,key,len(key))
    ctx = new()
    try:
        return bool(k and ctx and init(ctx,None,None,None,k)==1 and
                    verify(ctx,sig,len(sig),payload,len(payload))==1)
    finally:
        if ctx:drop(ctx)
        if k:destroy(k)

def b64(s):
    return base64.b64decode(s,validate=True)

def adjudicate(o, now, valid, g, record, duplicate):
    if duplicate:return 'duplicate'
    if not valid:return 'no_current_grant'
    if o['g']!=g or o['r']!=record:return 'stale_generation'
    if not o['v']:return 'not_authorized_at_issue'
    if not 0<=now-o['t']<TIMEOUT:return 'expired'
    return 'accepted'

class Operations:
    def __init__(self,plan,log):
        self.p,self.log=plan,log
        self.key=b64(os.environ['TRG32_AGENT_PUBLIC'])
        self.boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        self.session=None
        self.latest=0
        self.g=0
        self.last=''
        self.seen=set()
        self.count=0
        self.lock=threading.Lock()

    def permit(self):
        # Each operation rereads the single inode published by atomic rename.
        try:
            raw=Path('/app-auth/permit.json').read_bytes()
            need(0<len(raw)<65536,'permit_size')
            obj=parse(raw)
            payload=b64(obj['payload'])
            need(check(self.key,payload,b64(obj['signature'])),'signature')
            a=parse(payload)
            need(a['schema']==obj['schema']=='trg32-agent/v1' and
                 all(a[k]==self.p[k] for k in ('run','image','workload_uid','assessment_uid')) and
                 a['node']==self.p['peers']['target']['node'] and a['boot_id']==self.boot and
                 a['pod_uid']==self.p['peers']['target']['uid'] and a['cgroup_id']>0 and
                 a['app_cgroup_id']>0 and a['seq']>=self.latest and
                 (self.session is None or self.session==a['session']),'binding')
            self.session=a['session']
            self.latest=a['seq']
            need(a['generation']>=self.g and type(a['generation']) is int,'generation')
            b=time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            allowed=(a['reason']=='trusted' and a['allow'] is True and a['applied'] is True and
                     not a['pending'] and not a['expired'] and
                     a['boot_ns']<=b<a['deadline_boot_ns'] and
                     a['decided_at_ns']<=time.time_ns()<a['expires_at_ns'])
            if allowed:
                self.g=a['generation']
                self.last=a['record_sha256']
            return a['seq'],allowed,a['deadline_boot_ns'],a['expires_at_ns']
        except (OSError,ValueError,TypeError,KeyError):
            return 0,False,0,0

    def issue(self,m,begin):
        with self.lock:
            tick=time.monotonic_ns()
            thread=time.thread_time_ns()
            seq,v,d,e=self.permit()
            o=dict(g=self.g,r=self.last,t=begin['lo'],v=v,s=seq)
            self.log.write('app_issue',message=m,op=o,cpu=time.thread_time_ns()-thread,
                           ns=time.monotonic_ns()-tick)
            return o

    def consume(self,m,o):
        with self.lock:
            tick=time.monotonic_ns()
            thread=time.thread_time_ns()
            need(isinstance(o,dict) and set(o)=={'g','r','s','t','v'} and
                 all(type(o[k]) is int and o[k]>=0 for k in ('g','s','t')) and
                 type(o['v']) is bool and isinstance(o['r'],str),'ticket')
            key=(m['src'],m['mode'],m['seq'])
            dup=key in self.seen
            self.seen.add(key)
            seq,v,d,e=self.permit()
            before=self.count
            b=time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            u=time.time_ns()
            now=time.monotonic_ns()
            reason=adjudicate(o,now,v and b<d and u<e,self.g,self.last,dup)
            if reason=='accepted':
                self.count+=1
            done=time.monotonic_ns()
            self.log.write('app_result',message=m,op=o,grant=seq,reason=reason,
                           before=before,after=self.count,check=now,done=done,boot=b,utc=u,
                           cpu=time.thread_time_ns()-thread,ns=done-tick)
            return reason
