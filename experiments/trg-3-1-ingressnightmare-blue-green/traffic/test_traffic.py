"""Tests sans acquisition. Aucun bind, DNS, certificat ni connexion."""
import io
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import bench
import generator
import serve
import spec
import verify

class Recorder:
    def __init__(self):self.rows=[]
    def event(self,kind,**data):self.rows.append(dict(kind=kind,data=data,lo=10**12))

class Checks(unittest.TestCase):
    def test_schedule(self):
        for mode in spec.MODES:
            a=generator.schedule(mode,0)
            b=list(verify.schedules(mode))
            self.assertEqual(len(a),551 if mode!='fault'else 50)
            self.assertEqual(len(a),len(b))
            self.assertEqual(len(set(v[1]for v in a)),len(a))
            self.assertEqual(sum(v[2]=='new'for v in a),220 if mode!='fault'else 20)
            self.assertEqual(sum(v[2]=='keep'for v in a),220 if mode!='fault'else 20)
            for rec,truth in zip(a,sorted(b,key=lambda v:(v[2],v[0]))):
                t,rid,kind,index,method,path,body=rec
                self.assertEqual((rid,kind,t,method,path,body),truth[:-1])
                if kind!='long':
                    status,resp=spec.app(method,path,body,rid)
                    self.assertEqual(resp,truth[-1])
                    bad=mode=='fault'and rid=='W004'
                    self.assertEqual(status,400 if bad else 200)
                else:
                    self.assertEqual(truth[-1],b''.join(spec.beat(i)for i in range(49)))
    def test_heartbeat(self):
        group={('generator','beat'):[dict(lo=i*spec.TICK,data=dict(index=i,body=spec.sha(spec.beat(i))))for i in range(49)]}
        events,pause=verify.beat_proof(['generator'],group,0,0)
        self.assertEqual(pause['generator'],250000000)
        self.assertEqual(len(events),49)
        group['generator','beat'][22]['lo']+=1000000001
        self.assertRaises(ValueError,verify.beat_proof,['generator'],group,0,0)
    def test_no_outside(self):
        for dest,port in spec.PORTS.items():
            self.assertEqual(spec.address(dest,spec.LOCAL),('127.0.0.1',port))
        with patch('socket.getaddrinfo')as dns:
            self.assertRaises(ValueError,spec.address,'foreign',spec.POD)
            self.assertFalse(dns.called)
            dns.return_value=[(None,None,None,None,('127.0.0.1',443))]
            self.assertRaises(ValueError,spec.address,'blue',spec.POD)
    def test_no_implicit_retry(self):
        with patch('socket.socket')as maker:
            maker.return_value.connect.side_effect=ConnectionRefusedError()
            c=spec.Link('blue',spec.LOCAL)
            self.assertRaises(ConnectionRefusedError,c.connect)
            self.assertEqual(maker.return_value.connect.call_count,1)
            self.assertFalse(c.auto_open)
    def test_command(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent)as tmp:
            root=Path(tmp)
            for n in ('commands','acks'):(root/n).mkdir()
            j=Recorder()
            c=serve.Routing(root,'switch','test',j)
            self.assertEqual(c.choose('M0000'),'blue')
            with patch('time.monotonic_ns',side_effect=[30*spec.NS,33*spec.NS,45*spec.NS]):
                for i,(op,when)in enumerate(spec.COMMANDS,1):
                    bench.command(root,'test',i,op)
                    c.poll()
                    self.assertTrue(c.valid)
                    self.assertEqual(c.choose('M%04d'%i),'blue'if i==1 else'green')
            steps=verify.routing(root,dict(run='test',mode='switch',start_ns=0),dict(stable=j.rows))
            self.assertEqual(len(steps),3)
            self.assertRaises(FileExistsError,bench.command,root,'test',1,'revoke')
            self.assertRaises(ValueError,bench.command,root,'test',2,'revoke')
            j.rows[-1]['data']['pool']='blue'
            self.assertRaises(ValueError,verify.routing,root,dict(run='test',mode='switch',start_ns=0),dict(stable=j.rows))
    def test_wrong_run(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent)as tmp:
            root=Path(tmp)
            for n in ('commands','acks'):(root/n).mkdir()
            c=serve.Routing(root,'switch','test',Recorder())
            bench.command(root,'other',1,'revoke')
            c.poll()
            self.assertFalse(c.valid)
            self.assertRaises(ValueError,c.choose,'M0000')
    def test_tamper(self):
        self.assertRaises(ValueError,verify.exact,b'{"i":1}')
        self.assertRaises(ValueError,verify.exact,b'{"i":1,"i":2}\n')
        self.assertRaises(ValueError,spec.parse,b'{"i":1,"i":2}')
    def test_prices(self):
        for body in (b'{}',b'{"sku":"tea","units":-2}',b'{"sku":"other","units":1}',b'{"sku":"tea","units":true}'):
            self.assertEqual(spec.app('POST','/cart',body,'M0001')[0],400)
    def test_latency(self):
        self.assertEqual(verify.pct([v*1000000 for v in range(1,101)]),dict(n=100,p50_ms=50,p95_ms=95,p99_ms=99,max_ms=100))

if __name__=='__main__':unittest.main()

