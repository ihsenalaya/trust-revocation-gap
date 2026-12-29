"""Paramètres du banc fermé. Les destinations et les URI ne sont pas configurables par les requêtes."""
import hashlib
import http.client
import json
import os
import re
import resource
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

NS=1_000_000_000
TICK=NS//4
HOST='shop.trg.invalid'
LOOP='127.0.0.1'
PORTS={'stable':8443,'blue':9443,'green':10443,'backend':8080}
COLORS=('blue','green')
MODES=('blue','green','switch','fault')
COMMANDS=(('revoke',30),('switch',33),('retire',45))
ZERO='0'*64
BEATS=49
SKU=(('teapot',1975),('mug',725),('tea',395))
LOCAL='loopback-relays-no-kubernetes'
POD='kubernetes-services'
def check(ok,why):
    if not ok:raise ValueError(why)
def packed(x):
    return json.dumps(x,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode('ascii')
def sha(b):return hashlib.sha256(b).hexdigest()
def pairs(values):
    result=dict(values)
    check(len(result)==len(values),'duplicate_key')
    return result
def parse(x):return json.loads(x,object_pairs_hook=pairs,parse_constant=lambda k:check(False,'constant'))
def run_id(run):check(re.fullmatch('[a-z0-9-]{1,60}',run),'run_id')
def seconds(mode):return 10 if mode=='fault'else 110
def beat(n):return ('L000|%03d|heartbeat\n'%n).encode('ascii')
def read(path):
    check(not path.is_symlink()and path.is_file()and path.stat().st_size<=65536,'file')
    return parse(path.read_bytes())
def write(path,data):
    with path.open('xb')as f:
        f.write(packed(data)+b'\n')
        f.flush()
        os.fsync(f.fileno())
def publish(path,data):
    # Création exclusive. Aucun remplacement même en cas de deux auteurs.
    pending=path.with_name('.'+path.name+'.pending')
    write(pending,data)
    os.link(pending,path)
    pending.unlink()
def wait_until(target):
    delay=target-time.monotonic_ns()
    if delay>0:time.sleep(delay/NS)
def usage():
    r=resource.getrusage(resource.RUSAGE_SELF)
    return dict(cpu_ns=time.process_time_ns(),rss_high_kib=r.ru_maxrss)
class Journal:
    def __init__(self,role,run,scope,path=None):
        self.role=role
        self.run=run
        self.scope=scope
        self.seq=0
        self.lock=threading.Lock()
        self.prev=ZERO
        self.f=path.open('xb')if path else sys.stdout.buffer
        self.event('open',**usage())
    def event(self,kind,**data):
        with self.lock:
            a=time.monotonic_ns()
            utc=time.time_ns()
            b=time.monotonic_ns()
            row=dict(run=self.run,scope=self.scope,role=self.role,seq=self.seq,kind=kind,
                     lo=a,utc=utc,hi=b,prev=self.prev,data=data)
            self.prev=sha(packed(row))
            self.f.write(packed(dict(row,hash=self.prev))+b'\n')
            self.f.flush()
            self.seq+=1
            return b
    def close(self):
        self.event('close',previous=self.seq,**usage())
        if self.f is not sys.stdout.buffer:
            os.fsync(self.f.fileno())
            self.f.close()

def ssl_server(root):
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version=ssl.TLSVersion.TLSv1_2
    c.load_cert_chain(root/'tls.crt',root/'tls.key')
    c.set_alpn_protocols(['http/1.1'])
    return c
def ssl_client(root):
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version=ssl.TLSVersion.TLSv1_2
    c.load_verify_locations(cafile=str(root/'ingress-ca.crt'))
    c.set_alpn_protocols(['http/1.1'])
    return c
def address(dest,scope):
    if scope==LOCAL:
        return LOOP,PORTS[dest]
    check(scope==POD and dest in COLORS,'destination')
    # Une seule ClusterIP IPv4 du Service désigné. Aucun repli sur une autre adresse.
    import ipaddress
    ips={r[4][0]for r in socket.getaddrinfo(dest+'.trg31-bg.svc',443,socket.AF_INET,socket.SOCK_STREAM)}
    check(len(ips)==1,'service_ip')
    ip=ips.pop()
    check(any(ipaddress.IPv4Address(ip)in ipaddress.ip_network(cidr)for cidr in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')),'private_service')
    return ip,443
class Link(http.client.HTTPConnection):
    """Un connect explicite. Aucun nouvel essai après échec ou fermeture."""
    def __init__(self,dest,scope,ctx=None):
        self.address=address(dest,scope)
        self.ctx=ctx
        super().__init__(HOST,port=self.address[1],timeout=1)
        self.auto_open=0
    def connect(self):
        check(self.sock is None,'connection_already_open')
        s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        s.settimeout(1)
        try:
            s.connect(self.address)
            self.sock=self.ctx.wrap_socket(s,server_hostname=HOST)if self.ctx else s
        except BaseException:
            s.close()
            raise
def cause(e):
    if isinstance(e,TimeoutError):return 'timeout'
    if isinstance(e,ssl.SSLError):return 'tls'
    if isinstance(e,ConnectionRefusedError):return 'refused'
    if isinstance(e,ConnectionResetError):return 'reset'
    if isinstance(e,http.client.HTTPException):return 'http'
    if isinstance(e,OSError):return 'io'
    if type(e)is ValueError and re.fullmatch('[a-z_]{1,32}',str(e)):return str(e)
    return 'internal'
def issue(n):
    if n%4 in (0,3):return 'GET','/catalog',b''
    k=(n//2)%3
    return 'POST','/cart',packed(dict(sku=SKU[k][0],units=1+n%5))
def headers(run,rid,hold):
    return {'Host':HOST,'X-Trg31-Run':run,'X-Trg31-Id':rid,'Connection':'keep-alive'if hold else'close',
            'Content-Type':'application/json','Cache-Control':'no-store','Accept-Encoding':'identity'}
def app(method,path,body,rid):
    if method=='GET'and path=='/catalog'and not body:
        return 200,packed(dict(id=rid,catalog=[dict(sku=k,cents=v)for k,v in SKU]))
    if method=='POST'and path=='/cart':
        try:
            item=parse(body)
            check(set(item)=={'sku','units'}and type(item['units'])is int and 1<=item['units']<=5,'cart')
            return 200,packed(dict(id=rid,cart=item,total_cents=dict(SKU)[item['sku']]*item['units']))
        except (ValueError,TypeError,KeyError):
            pass
    if method=='GET'and path=='/health'and not body:
        return 200,packed(dict(id=rid,status='healthy'))
    return 400,packed(dict(id=rid,error='invalid_request'))

