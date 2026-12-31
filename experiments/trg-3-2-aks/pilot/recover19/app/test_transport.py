"""Local deterministic checks only. No cluster, real traffic, or measured latencies."""
from pathlib import Path
import json
import socket
import struct
import sys
import threading
import types
import unittest

HERE=Path(__file__).resolve().parent
PILOT=HERE.parents[1]
sys.path[:0]=[str(HERE),str(PILOT/'mixed16/app'),
              str(PILOT.parents[1]/'trg-3-1-ebpf-enforcement/lecture/verifier')]
import context16
import transport


def module():
    fresh=context16.files()['probe.py'].decode()
    source=transport.apply(fresh)
    scope=types.ModuleType('probe19')
    scope.__file__=str(HERE/'probe.py')
    exec(compile(source,'probe.py','exec'),vars(scope))
    return scope


class SimulatedStream:
    """A stream with two frames held until the second slot after reopening."""
    def __init__(self,index,clock):
        self.port=41000+index
        self.clock=clock
        self.data=bytearray()
        self.timeout=None
        self.closed=False
        self.writes=[]
    def bind(self,*a):pass
    def connect(self,*a):pass
    def setsockopt(self,*a):pass
    def close(self):self.closed=True
    def getsockname(self):return ('local',self.port)
    def setblocking(self,flag):self.timeout=None if flag else 0
    def gettimeout(self):return self.timeout
    def settimeout(self,t):self.timeout=t
    def getsockopt(self,level,opt,n):
        if (level,opt,n)!=(socket.IPPROTO_TCP,socket.TCP_INFO,148):
            raise ValueError('TCP_INFO')
        info=bytearray(n)
        info[0]=1
        info[4]=int(bool(self.data))
        for offset,value in [(8,200000),(24,int(bool(self.data))),(100,7),(144,len(self.data))]:
            struct.pack_into('=I',info,offset,value)
        return bytes(info)
    def sendall(self,frame):
        req=json.loads(frame)
        self.writes.append(req['seq'])
        req.pop('op')
        req.update(server_token=str(self.port),responder=req['dst'],operation='accepted')
        self.data.extend(json.dumps(req).encode()+b'\n')
    def recv(self,n):
        if self.port==41000 and 3<=self.clock[0]<=6:
            if self.timeout==0:
                raise BlockingIOError
            raise TimeoutError
        if not self.data:
            raise BlockingIOError
        # Both partial frames and back-to-back responses.
        k=min(n,81)
        data=self.data[:k]
        del self.data[:k]
        return bytes(data)


class TransportTests(unittest.TestCase):
    def test_existing_source_only(self):
        with self.assertRaises(ValueError):
            transport.apply('class Peer: pass')
        original=context16.files()['probe.py'].decode()
        with self.assertRaises(ValueError):
            transport.apply(transport.apply(original))

    def test_reserve_cannot_reopen_on_old_generation(self):
        route=module().Recovery()
        clean=dict(state=1,unacked=0,outq=0,notsent=0)
        self.assertEqual(route.choose(0,1,True,7,0,None),0)
        self.assertEqual(route.choose(1,2,True,7,0,clean),1)
        self.assertEqual(route.choose(2,3,True,8,0,clean),0)
        self.assertEqual(route.choose(3,4,False,8,0,clean),0)
        self.assertEqual(route.choose(4,0,False,8,0,clean),0)
        self.assertEqual(route.choose(5,5,True,8,0,clean),0)
        self.assertEqual(route.choose(6,6,True,9,0,clean),1)
        for k in clean:
            dirty=dict(clean)
            dirty[k]=3
            self.assertEqual(route.choose(7,7,True,9,0,dirty),1)
        self.assertEqual(route.choose(8,8,True,9,1,clean),1)
        self.assertEqual(route.choose(9,9,True,9,0,clean),0)
        self.assertEqual(route.choose(10,10,True,10,0,clean),0)

    def test_same_offer_both_directions(self):
        for src,dst in [('client','target'),('target','client')]:
            with self.subTest(src=src):
                m=module()
                trace=[]
                issued=[]
                streams=[]
                tick=[-1]
                def opening(*args):
                    stream=SimulatedStream(len(streams),tick)
                    streams.append(stream)
                    return stream
                m.socket=types.SimpleNamespace(**dict(vars(socket),socket=opening))
                m.fcntl=types.SimpleNamespace(ioctl=lambda stream,*a:struct.pack('=i',len(stream.data)))
                m.until=lambda due:tick.__setitem__(0,due//m.STEP)
                p=m.Peer.__new__(m.Peer)
                p.role=src
                p.p=dict(duration_s=3,run='unit-test')
                p.me=dict(uid=src,ip=src)
                p.peers={dst:dict(uid=dst,ip=dst)}
                p.j=types.SimpleNamespace(at=0,write=lambda k,**kw:trace.append((k,kw)))
                def permit():
                    self.assertTrue(p.ops.lock.locked())
                    if tick[0]>=5:
                        p.ops.g=5
                    return tick[0]+1,tick[0] not in (3,4),0,0
                p.ops=types.SimpleNamespace(lock=threading.Lock(),g=3,permit=permit,
                         issue=lambda req,b:issued.append(req['seq']))
                p.flow(dst,'persistent')
                self.assertEqual(issued,list(range(12)))
                self.assertEqual(len(streams),2)
                self.assertTrue(all(c.closed for c in streams))
                self.assertEqual(streams[0].writes,[0,2,3,4,7,8,9,10,11])
                self.assertEqual(streams[1].writes,[1,5,6])
                attempts=[d for k,d in trace if k=='attempt']
                self.assertEqual([x['recovery']['lane'] for x in attempts],
                                 [0,1,0,0,0,1,1,0,0,0,0,0])
                self.assertEqual(len({x['message']['connection'] for x in attempts}),2)
                for k in ('sent','reply','result'):
                    self.assertEqual(sorted(d['message']['seq'] for t,d in trace if t==k),
                                     list(range(12)))
                self.assertEqual([d['message']['seq'] for k,d in trace if k=='result'
                                  and d['outcome']!='ok'],[3,4])
                self.assertEqual([d['message']['seq'] for k,d in trace if k=='reply'],
                                 [0,1,2,5,6,3,4,7,8,9,10,11])
                data=attempts[5]['recovery']
                self.assertEqual(data['old'],2)
                self.assertEqual(data['tcp']['rto_us'],200000)
                self.assertEqual(data['tcp']['total_retrans'],7)
                self.assertGreater(data['tcp']['outq'],0)
                self.assertEqual(attempts[7]['recovery']['old'],0)

if __name__=='__main__':
    unittest.main()
