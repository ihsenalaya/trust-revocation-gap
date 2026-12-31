"""Instrumental control only. Real image receiver, disposable IPv4 loopback sessions."""
import base64,hashlib,json,os,secrets,socket,sys,threading,time,zlib
from pathlib import Path
sys.path.insert(0,"/opt/trg31")
import probe
from evidence import STEP,TIMEOUT,NS,clock,text_bytes,need,until

N=104
ADDR="127.0.0.1"
now=time.monotonic_ns
sha=lambda b:hashlib.sha256(b).hexdigest()

class Log:
    def __init__(self,t):
        self.ref=t
        self.end=t+N*STEP
        self.events=[]
        self.peer=set()
    def write(self,kind,**r):
        stamp=now()-self.ref
        if kind=="socket_end":
            self.events.append([kind,r["reason"],stamp])
        elif kind in ("received","responded"):
            m=r["message"]
            self.peer.add((m["connection"],r["server_token"],r["remote_port"]))
            self.events.append([kind,m["seq"],stamp])
        else:self.events.append(["error","unknown",stamp])

def sample(name,origin,run,uid):
    # The role names here identify loopback streams. All share one real Pod UID.
    p=probe.Peer.__new__(probe.Peer)
    p.role="target" if name!="witness" else "witness"
    p.p={"run":run,"duration_s":26}
    p.me={"uid":uid}
    p.peers={"client":{"ip":ADDR,"uid":uid}}
    p.slots=threading.BoundedSemaphore(1)
    p.slots.acquire()
    p.errors=0
    p.lock=threading.Lock()
    p.j=Log(origin)
    fresh=name.startswith("new")
    cut=[];orders=[];answers=[]
    token=secrets.token_hex(16)
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.bind((ADDR,0));listener.listen(1)
        listener.settimeout(.18)
        c=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        c.settimeout(.18)
        c.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        c.bind((ADDR,0))
        c.connect(listener.getsockname())
        remote,addr=listener.accept()
        need(addr==c.getsockname() and addr[0]==ADDR and c.getpeername()==listener.getsockname(),"tuple")
    th=threading.Thread(target=p.receive,args=(remote,addr),daemon=True)
    th.start()
    def close_peer():
        until(origin+84*STEP-80_000_000)
        cut.append(now()-origin)
        try:
            remote.shutdown(socket.SHUT_RDWR)
            cut.append(now()-origin)
        except OSError:cut.append(None)
    if name=="loss":threading.Thread(target=close_peer,daemon=True).start()
    buf=bytearray()
    sent={}
    dead=False
    try:
        for i in ([int(name[3:])] if fresh else range(N)):
            due=origin+i*STEP
            until(due)
            start=now()
            lag=start-due
            if name=="silent" and 20<=i<64:
                orders.append([i,lag,"silent",None,None]);continue
            if dead:
                orders.append([i,lag,"closed",None,None]);continue
            deadline=start+TIMEOUT
            stage="send"
            m=dict(run=run,src="client",dst=p.role,mode="new" if fresh else "persistent",
                   seq=i,uid=uid,nonce=secrets.token_hex(16),connection=token)
            sent_ok=False
            try:
                c.settimeout(max(.001,(deadline-now())/NS))
                c.sendall(text_bytes(m)+b"\n")
                sent[i]=m
                sent_ok=True
                stage="response"
                while True:
                    r=probe.frame(c,deadline,buf)
                    at=now()
                    server=r.pop("server_token")
                    need(r.pop("responder")==uid and r==sent.pop(r["seq"]),"identity")
                    need((token,server,addr[1]) in p.j.peer,"server_identity")
                    answers.append([r["seq"],at-origin])
                    if r==m:
                        outcome="ok" if at<=deadline else "late"
                        break
            except (OSError,TimeoutError) as e:
                outcome=probe.code(e)
                if (stage,outcome)!=("response","timeout"):dead=True
            orders.append([i,lag,outcome,now()-start,sent_ok])
    finally:
        c.close()
        th.join(.8)
    need(not th.is_alive() and not p.errors,"handler")
    need(len(p.j.peer)<=1,"socket_identity")
    peer=sha(text_bytes(list(p.j.peer))) if p.j.peer else None
    return dict(order=orders,answers=answers,events=p.j.events,forced=cut,session_sha256=peer)

def bench(run,uid):
    need(STEP==250_000_000 and TIMEOUT==180_000_000,"protocol")
    out={}
    base=clock()
    t=now()+800_000_000
    def measure(name):
        if name.startswith("new"):until(t+int(name[3:])*STEP-100_000_000)
        out[name]=sample(name,t,run,uid)
    names=("silent","witness","loss","new70","new90")
    threads=[threading.Thread(target=measure,args=(k,)) for k in names]
    for th in threads:th.start()
    checks=[]
    for i in range(N):
        until(t+i*STEP)
        checks.append(clock())
    for th in threads:th.join(2)
    need(all(not th.is_alive() for th in threads) and set(out)==set(names),"missing")
    return dict(schema="loopback-idle/1",run=run,pod_sha256=sha(uid.encode()),origin=t,
                probe=sha(Path(probe.__file__).read_bytes()),clocks=[base]+checks+[clock()],flows=out)

if __name__=="__main__":
    data=text_bytes(bench(os.environ["POD_NAME"],os.environ["POD_UID"]))
    print(base64.b64encode(zlib.compress(data,9)).decode("ascii"),flush=True)
