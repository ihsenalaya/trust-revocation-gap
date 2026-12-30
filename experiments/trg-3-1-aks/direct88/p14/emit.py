"""Read bounded node samples at fixed deadlines and send only projected observations."""
import os
import hashlib
import threading
import queue
from observer import SECOND, PERIOD, Bound, running, stamp, pack, wait, now, need
import http.client
import json
import time


def exchange(path, payload):
    raw=pack(payload)
    c=http.client.HTTPConnection(os.environ["RUN"]+".trg-q1.svc",8079,timeout=2)
    try:
        # AP203 offset measurement excludes TCP handshake and DNS.
        c.connect()
        a=stamp()
        c.request("POST","/"+path,raw,headers={"X-UID":os.environ["POD_UID"],"X-Node":os.environ["NODE"]})
        r=c.getresponse()
        data=r.read(1024)
        b=stamp()
        need(r.status==200,"collector")
        ack=json.loads(data)
        need(ack["sha"]==hashlib.sha256(raw).hexdigest(),"ack")
        return [a,ack["ts"],b],ack["phase"]
    finally:
        c.close()


def sync():
    return [exchange("offset",{})[0] for _ in range(12)]


def observe(report):
    deadline=now()+450*SECOND
    for _ in range(90):
        try:
            if exchange("ready",report)[1]=="clock":
                break
        except (OSError,ValueError):
            pass
        time.sleep(1)
    else:
        raise TimeoutError("collector")
    samples=[]
    first=now()
    for i in range(481):
        wait(first+i*PERIOD)
        samples.append(stamp())
    exchange("before",dict(clock=samples,offset=sync()))
    q=queue.Queue(128)
    stop=threading.Event()
    drained=threading.Event()
    def writer():
        try:
            while not drained.is_set() or not q.empty():
                try: row=q.get(timeout=.25)
                except queue.Empty: continue
                if exchange("frame",row)[1]=="end":
                    stop.set()
        finally:
            stop.set()
    t=threading.Thread(target=writer,daemon=True)
    t.start()
    targets={}
    seq=0
    due=now()
    while not stop.is_set() and now()<deadline:
        wait(due)
        a=stamp()
        rows=[]
        reason=None
        try:
            rows=running()
        except Exception as exc:
            reason=type(exc).__name__
        b=stamp()
        linux=[]
        error=None
        try:
            need(reason is None,"cri-unknown")
            for c in rows:
                if c["cid"] not in targets:
                    targets[c["cid"]]=Bound(c)
                need(targets[c["cid"]].c==c,"drift")
            linux=[t.sample() for t in targets.values()]
        except Exception as exc:
            error=str(exc) if type(exc) is ValueError and str(exc).isascii() and len(str(exc))<28 else type(exc).__name__
        z=stamp()
        q.put_nowait(dict(seq=seq,cri=[a,b,rows,reason],linux=[b,z,linux,error]))
        seq+=1
        due+=PERIOD
        while due<now():
            due+=PERIOD
    drained.set()
    t.join(timeout=10)
    need(stop.is_set() and not t.is_alive() and q.empty() and now()<deadline,"transport")
    exchange("after",dict(offset=sync(),count=seq))

