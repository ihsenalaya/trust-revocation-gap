"""One isolated AKS replay. Four TCP loopback lanes, public log with relative times."""
import json
import os
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from operations import Operations, TIMEOUT

clock = time.monotonic_ns
plan = dict(run='sync21', image=os.environ['IMAGE'], workload_uid='sync21-fixture',
            assessment_uid='sync21-renewals',
            peers=dict(target=dict(uid=os.environ['POD'], node=os.environ['NODE'])))
lock = threading.Lock()

class Log:
    def write(self, kind, **k):
        if kind!='app_result':
            return
        o, m = k['op'], k['message']
        old = k.get('livegen_result', {})
        row = [m['seq'], m['src'], m['mode'], o['t']-base, k['check']-base,
               k['done']-base, o['g'], o['s'], int(o['v']), k['grant'],
               k['before'], k['after'], k['reason'], o['r'],
               old.get('old_reason',''),old.get('after_old','')]
        with lock:
            print(','.join(map(str,row)),flush=True)

def connect():
    with lock:
        tx=socket.create_connection(listener.getsockname(),timeout=2)
        rx=listener.accept()[0]
        if rx.getpeername()!=tx.getsockname():
            raise ValueError('TCP lane mismatch')
    rx.settimeout(2)
    return tx,rx

def frame(sock):
    data=b''
    while not data.endswith(b'\n'):
        buf=sock.recv(2048)
        if not buf or len(data)>4096:
            raise ValueError('incomplete frame')
        data+=buf
    return data

def lane(src, dst, mode):
    tx,rx=connect() if mode=='persistent' else (None,None)
    for i in range(534):
        time.sleep(max(0,(base+i*250000000-clock())/1e9))
        msg=dict(src=src,dst=dst,mode=mode,seq=i)
        op=peers[src].issue(msg,{'lo':clock()})
        if mode=='new':
            tx,rx=connect()
        tx.sendall(json.dumps([msg,op]).encode()+b'\n')
        message,received=json.loads(frame(rx))
        answer=peers[dst].consume(message,received)
        rx.sendall(answer.encode()+b'\n')
        if frame(tx).strip()!=answer.encode():
            raise ValueError('response mismatch')
        if mode=='new' or i==533:
            rx.close()
            tx.close()

if __name__=='__main__':
    if TIMEOUT!=180000000:
        raise ValueError('wrong freshness threshold')
    listener=socket.socket()
    listener.bind(('127.0.0.1',0))
    listener.listen(8)
    listener.settimeout(2)
    deadline=clock()+30000000000
    while True:
        try:
            control=socket.create_connection(('127.0.0.1',19021),timeout=4)
            break
        except ConnectionRefusedError:
            if clock()>deadline:
                raise
            time.sleep(.1)
    control.sendall(b'S')
    key,t=frame(control).decode().split()
    base=int(t)
    os.environ['TRG32_AGENT_PUBLIC']=key
    peers={k:Operations(plan,Log()) for k in ('client','target')}
    print('seq,src,mode,start,check,done,issued,receipt,valid,gate,before,after,reason,record,old,after_old',flush=True)
    with ThreadPoolExecutor(4) as pool:
        tasks=[pool.submit(lane,s,d,m) for s,d in [('client','target'),('target','client')]
               for m in ['new','persistent']]
        for task in tasks:
            task.result()
    control.sendall(b'D')
    if control.recv(1)!=b'X':
        raise ValueError('denial not observed')
    for s,d in [('client','target'),('target','client')]:
        with peers[s].lock:
            proof=peers[s].lg_receipts[(peers[s].g,peers[s].last)]
            old=dict(g=proof['generation'],r=proof['record_sha256'],t=clock(),v=True,s=proof['seq'])
        peers[d].consume(dict(src=s,dst=d,mode='negative',seq=534),old)
    control.sendall(b'Z')
    control.close()
    listener.close()
