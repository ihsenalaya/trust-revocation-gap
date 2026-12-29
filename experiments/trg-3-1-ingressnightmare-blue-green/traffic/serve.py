"""Serveurs locaux et points d'entrée réservés aux Pods autorisés après qualification."""
import http.server
import os
import re
import signal
import socket
import ssl
import sys
import threading
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import spec as s

class Routing:
    def __init__(self,root,mode,run,j):
        self.done=0
        self.root=root
        self.run=run
        self.color='green'if mode=='green'else'blue'
        self.mode=mode
        self.lock=threading.Lock()
        self.j=j
        self.valid=True
    def poll(self):
        if self.mode!='switch'or self.done>=3 or not self.valid:return
        i=self.done+1
        name='%06d.json'%i
        path=self.root/'commands'/name
        if not path.exists():return
        try:
            cmd=s.read(path)
            wanted=dict(run=self.run,seq=i,action=s.COMMANDS[i-1][0])
            s.check(cmd==wanted and type(cmd['seq'])is int,'command_order')
            with self.lock:
                if i==2:self.color='green'
                self.done=i
                ack=dict(**wanted,pool=self.color,at_ns=time.monotonic_ns())
                self.j.event('command',**ack)
                s.publish(self.root/'acks'/name,ack)
        except Exception as exc:
            with self.lock:self.valid=False
            self.j.event('command_error',cause=s.cause(exc))
    def choose(self,rid):
        with self.lock:
            s.check(self.valid,'command_error')
            self.j.event('route',id=rid,pool=self.color,revision=self.done)
            return self.color

class Server(http.server.ThreadingHTTPServer):
    daemon_threads=True
    request_queue_size=32
    def __init__(self,root,tls,role,scope,mode,run,j):
        self.role,self.scope,self.run,self.j=role,scope,run,j
        self.control=Routing(root,mode,run,j)
        self.tls=s.ssl_server(tls)if role!='backend'else None
        self.verifier=s.ssl_client(tls)if role=='stable'else None
        self.ordinal=0
        self.lock=threading.Lock()
        self.capacity=threading.BoundedSemaphore(32)
        super().__init__((s.LOOP if scope==s.LOCAL else'0.0.0.0',s.PORTS[role]),Handler)
    def handle_error(self,request,client_address):
        self.j.event('socket_error')
    def process_request_thread(self,request,address):
        if not self.capacity.acquire(False):
            request.close()
            self.j.event('over_capacity')
            return
        try:
            request.settimeout(3)
            request.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            if self.tls:request=self.tls.wrap_socket(request,server_side=True)
            super().process_request_thread(request,address)
        except Exception as exc:
            self.j.event('handshake_error',cause=s.cause(exc))
            request.close()
        finally:self.capacity.release()

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args):pass
    def setup(self):
        super().setup()
        with self.server.lock:
            self.server.ordinal+=1
            self.conn=self.server.ordinal
    def put(self,status,n,pool):
        self.send_response_only(status)
        self.send_header('Content-Length',str(n))
        self.send_header('Content-Type','application/octet-stream'if self.stream else'application/json')
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Accel-Buffering','no')
        self.send_header('X-Trg31-Id',self.rid)
        self.send_header('X-Trg31-App','shop')
        if pool:self.send_header('X-Trg31-Pool',pool)
        if self.close_connection:self.send_header('Connection','close')
        self.end_headers()
        self.started=True
    def forward(self,body,dest):
        srv=self.server
        c=s.Link(dest,srv.scope,srv.verifier)
        try:
            c.connect()
            srv.j.event('upstream',id=self.rid,dest=dest,source_port=c.sock.getsockname()[1],
                        tls=c.sock.version()if srv.verifier else None)
            c.request(self.command,self.path,body=body,headers=s.headers(srv.run,self.rid,False))
            reply=c.getresponse()
            s.check(reply.getheader('X-Trg31-Id')==self.rid and reply.getheader('X-Trg31-App')=='shop','upstream_identity')
            pool=reply.getheader('X-Trg31-Pool')if srv.role=='stable'else srv.role
            if srv.role=='stable':s.check(pool in (dest,None),'wrong_pool')
            if self.stream:
                s.check(reply.status==200,'stream_status')
                self.put(200,len(s.beat(0))*s.BEATS,pool)
                for i in range(s.BEATS):
                    chunk=reply.readline(128)
                    s.check(chunk==s.beat(i),'stream_content')
                    self.wfile.write(chunk)
                    srv.j.event('beat',id=self.rid,index=i)
                s.check(not reply.read(1),'stream_excess')
                return 200,s.sha(b''.join(map(s.beat,range(s.BEATS))))
            b=reply.read(4097)
            s.check(len(b)<=4096,'body_size')
            self.put(reply.status,len(b),pool)
            self.wfile.write(b)
            return reply.status,s.sha(b)
        finally:c.close()
    def application(self,body):
        if self.stream:
            self.put(200,len(s.beat(0))*s.BEATS,None)
            start=time.monotonic_ns()
            for i in range(s.BEATS):
                s.wait_until(start+i*s.TICK)
                self.wfile.write(s.beat(i))
                self.server.j.event('beat',id=self.rid,index=i)
            return 200,s.sha(b''.join(map(s.beat,range(s.BEATS))))
        status,b=s.app(self.command,self.path,body,self.rid)
        self.put(status,len(b),None)
        self.wfile.write(b)
        return status,s.sha(b)
    def do_GET(self):
        srv=self.server
        self.started=False
        self.rid='invalid'
        self.stream=False
        try:
            for k in ('Host','X-Trg31-Id','X-Trg31-Run'):
                s.check(len(self.headers.get_all(k,[]))==1,'header')
            s.check(self.headers['Host']==s.HOST and self.headers['X-Trg31-Run']==srv.run,'host')
            s.check(len(self.headers.get_all('Content-Length',[]))<=1 and not self.headers.get_all('Transfer-Encoding'),'framing')
            n=int(self.headers.get('Content-Length','0'))
            s.check(0<=n<=256,'body_size')
            body=self.rfile.read(n)
            s.check(len(body)==n,'body_length')
            rid=self.headers['X-Trg31-Id']
            s.check(re.fullmatch('M[0-9]{4}|L000|W[0-9]{3}',rid),'request_id')
            self.rid=rid
            self.stream=rid=='L000'
            if self.stream:
                s.check((self.command,self.path,body)==('GET','/stream',b''),'stream_request')
            elif rid.startswith('W'):
                s.check(srv.role=='backend'and self.command=='GET'and self.path in ('/health','/health?bad=1')and not body,'witness')
            else:
                s.check((self.command,self.path,body)==s.issue(int(rid[1:])),'schema')
            srv.j.event('request',id=rid,method=self.command,path=self.path,body=s.sha(body),connection=self.conn,
                        client_port=self.client_address[1],tls=self.connection.version()if srv.tls else None)
            if srv.role=='backend':
                status,digest=self.application(body)
            else:
                dest=srv.control.choose(rid)if srv.role=='stable'else'backend'
                status,digest=self.forward(body,dest)
            srv.j.event('response',id=rid,status=status,body=digest,connection=self.conn)
        except Exception as exc:
            srv.j.event('error',id=self.rid,cause=s.cause(exc))
            self.close_connection=True
            if not self.started:
                try:
                    self.send_response_only(502)
                    self.send_header('Content-Length','0')
                    self.send_header('Connection','close')
                    self.end_headers()
                except OSError:pass
    do_POST=do_GET

def run(scope,role,root,tls,mode,run_id):
    s.run_id(run_id)
    s.check(mode in s.MODES,'mode')
    local=scope==s.LOCAL
    s.check((local and role in s.PORTS)or(scope==s.POD and role in ('backend','stable')),'role')
    j=s.Journal(role,run_id,scope,root/(role+'.jsonl')if local else None)
    server=Server(root,tls,role,scope,mode,run_id,j)
    server.timeout=.01 if role=='stable'else .1
    stop=threading.Event()
    signal.signal(signal.SIGTERM,lambda *a:stop.set())
    try:
        if local:s.write(root/('ready-'+role),dict(role=role))
        while not stop.is_set()and not(local and (root/'stop').exists()):
            if role=='stable':server.control.poll()
            server.handle_request()
    finally:
        server.server_close()
        j.close()
if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='pod':
        s.check(os.environ.get('TRG31_BG_VERIFIED')=='1','qualification')
        run(s.POD,sys.argv[2],Path('/routing'),Path('/tls'),os.environ['TRG31_BG_MODE'],os.environ['TRG31_BG_RUN'])
    else:
        s.check(len(sys.argv)==5 and sys.argv[1]=='local','mode')
        root,tls=map(Path,sys.argv[3:5])
        plan=s.read(root/'plan.json')
        run(s.LOCAL,sys.argv[2],root,tls,plan['mode'],plan['run'])

