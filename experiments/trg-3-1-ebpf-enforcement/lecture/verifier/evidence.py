"""Format v1. Le chaînage détecte les accidents, l'origine exige un scellement externe."""
import hashlib
import ipaddress
import json
import os
import re
import sys
import threading
import time
from pathlib import Path

NS=10**9
EPS=5_000_000
STEP=250_000_000
TIMEOUT=180_000_000
PORT=8080
ROLES=('client','target','witness')
PAIRS=(('client','target'),('target','client'),('client','witness'),('witness','client'))
MODES=('new','persistent')
ZERO='0'*64

def need(ok,why):
    if not ok:
        raise ValueError(why)

def text_bytes(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode('ascii')

def unique(entries):
    obj=dict(entries)
    need(len(obj)==len(entries),'duplicate_key')
    return obj

def parse(data):
    return json.loads(data,object_pairs_hook=unique,parse_constant=lambda _:need(False,'constant'))

def sha(b):
    return hashlib.sha256(b).hexdigest()

def ident(v):
    return isinstance(v,str)and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,126}',v))

def plan_ok(p,local=False):
    for k in ('run','namespace','assessment_uid','workload_uid'):
        need(ident(p[k]),'identity')
    need(p['backend']in ('A','B','C'),'backend')
    need(isinstance(p['image'],str)and re.fullmatch(r'[-A-Za-z0-9._/:]+@sha256:[0-9a-f]{64}',p['image']),'image_digest')
    need(type(p['generation'])is int and 0<p['generation']<2**64,'generation')
    need(type(p['start_ns'])is int and p['start_ns']>0,'start')
    need(type(p['duration_s'])is int and 4<=p['duration_s']<=600,'duration')
    peers=p['peers']
    need(set(peers)==set(ROLES),'roles')
    for key in ('ip','uid','name'):
        need(len({v[key]for v in peers.values()})==3,'distinct_peers')
    for v in peers.values():
        for key in ('uid','node','name'):
            need(ident(v[key]),'bad_peer')
        ip=ipaddress.IPv4Address(v['ip'])
        if local:
            need(ip.is_loopback,'loopback_only')
        else:
            need(any(ip in ipaddress.ip_network(cidr)for cidr in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')),'private_ipv4')
    return p

def read_plan(local=False):
    path=Path(os.environ.get('TRG31_PLAN_FILE','/plan/plan.json'))
    until=time.monotonic()+300
    while time.monotonic()<until:
        if path.is_file():
            raw=path.read_bytes()
            need(len(raw)<16384,'plan_size')
            if raw.strip()not in (b'',b'{}'):
                p=plan_ok(parse(raw),local)
                need(p['namespace']==os.environ['TRG31_NAMESPACE'],'namespace')
                return p
        time.sleep(.2)
    raise ValueError('plan_timeout')

def clock():
    lo=time.monotonic_ns()
    utc=time.time_ns()
    hi=time.monotonic_ns()
    return {'lo':lo,'utc':utc,'hi':hi}

def mono(c):
    return (c['lo']+c['hi'])//2

def until(t):
    delta=t-time.monotonic_ns()
    if delta>0:
        time.sleep(delta/NS)

def proc_start(pid='self'):
    return int(Path('/proc',str(pid),'stat').read_text().rsplit(')',1)[1].split()[19])

class Journal:
    def __init__(self,p,role,fp=None):
        self.prev=ZERO
        self.seq=0
        self.fp=fp or sys.stdout.buffer
        self.plan=sha(text_bytes(p))
        self.role=role
        self.lock=threading.Lock()
        self.base=clock()
        self.at=mono(self.base)+p['start_ns']-self.base['utc']
        self.end=self.at+p['duration_s']*NS
        self.write('open',base=self.base,boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                   pid=os.getpid(),start_ticks=proc_start(),cpu_ns=time.process_time_ns())
    def write(self,kind,**data):
        with self.lock:
            row=dict(v=1,seq=self.seq,plan=self.plan,role=self.role,kind=kind,stamp=clock(),prev=self.prev,data=data)
            self.prev=sha(text_bytes(row))
            self.fp.write(text_bytes(dict(row,hash=self.prev))+b'\n')
            self.fp.flush()
            self.seq+=1
    def close(self,errors=0):
        self.write('close',previous_rows=self.seq,errors=errors,cpu_ns=time.process_time_ns())

