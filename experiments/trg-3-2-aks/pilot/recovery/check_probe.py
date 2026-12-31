"""No cluster, TCP listener, external endpoint, or production output. Local socket pair only."""
import json
from pathlib import Path
import socket
import sys
import threading
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import probe
from evidence import NS,STEP,TIMEOUT,need,text_bytes

class Recorder:
    def __init__(self):
        self.end=time.monotonic_ns()+9*NS
        self.events=[]
    def write(self,k,**data):self.events.append((k,data))

def check(original=False):
    need(STEP==250_000_000 and TIMEOUT==180_000_000,"protocol")
    reader=probe.Peer.__new__(probe.Peer)
    reader.role="target"
    reader.j=Recorder()
    reader.peers={"client":{"ip":"127.0.0.1","uid":"source"}}
    reader.p={"run":"isolated","duration_s":9}
    reader.me={"uid":"sink"}
    reader.lock=threading.Lock()
    reader.errors=0
    reader.slots=threading.BoundedSemaphore(1)
    reader.slots.acquire()
    first,second=socket.socketpair()
    th=threading.Thread(target=reader.receive,args=(second,("127.0.0.1",31000)),daemon=True)
    th.start()
    def exchange(i):
        message=dict(run="isolated",src="client",dst="target",mode="persistent",seq=i,
                     uid="source",nonce=f"{i:032x}",connection="7"*32)
        first.sendall(text_bytes(message)+b"\n")
        reply=probe.frame(first,time.monotonic_ns()+TIMEOUT,bytearray())
        token=reply.pop("server_token")
        need(reply.pop("responder")=="sink" and reply==message,"reply")
        return token
    try:
        token=exchange(0)
        time.sleep(4.35)
        if original:
            th.join(.3)
            need(not th.is_alive() and reader.j.events[-1][1]["reason"]=="timeout","original")
        else:
            need(th.is_alive() and exchange(18)==token,"persistent")
    finally:
        first.close()
        th.join(.8)
    need(not th.is_alive() and reader.errors==0,"handler")
    events=reader.j.events
    need([k for k,_ in events]==["received","responded"]*(1 if original else 2)+["socket_end"],"timeline")
    need(events[-1][1]["reason"]==("timeout" if original else "reset"),"socket_end")
    print("offline_idle_fixture", "idle_timeout" if original else "same_session_then_explicit_close")

if __name__=="__main__":check()
