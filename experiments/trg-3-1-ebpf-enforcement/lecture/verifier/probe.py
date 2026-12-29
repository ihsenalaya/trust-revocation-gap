"""Pair TCP. Une socket par nouvelle requête, une seule socket pour tout le flux persistant."""
import os
import secrets
import socket
import sys
import threading
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from evidence import Journal, NS, PAIRS, MODES, PORT, STEP, TIMEOUT, clock, need, parse, read_plan, text_bytes, until

def frame(c,deadline,buf):
    while True:
        index=buf.find(b'\n')
        if index>=0:
            need(index<1024,'frame_length')
            line=bytes(buf[:index])
            del buf[:index+1]
            return parse(line)
        need(len(buf)<1024,'frame_length')
        remain=deadline-time.monotonic_ns()
        if remain<=0:
            raise TimeoutError
        c.settimeout(remain/NS)
        b=c.recv(1024)
        if not b:
            raise ConnectionResetError
        buf.extend(b)

def code(exc):
    if isinstance(exc,TimeoutError):
        return 'timeout'
    if isinstance(exc,ConnectionRefusedError):
        return 'refused'
    if isinstance(exc,(ConnectionResetError,BrokenPipeError)):
        return 'reset'
    if isinstance(exc,PermissionError):
        return 'prohibited'
    if isinstance(exc,OSError):
        return 'unavailable'
    return 'probe_error'

class Peer:
    def __init__(self,p,role):
        self.p=p
        self.role=role
        self.peers=p['peers']
        self.me=self.peers[role]
        for env,key in [('POD_UID','uid'),('POD_IP','ip'),('NODE_NAME','node')]:
            need(os.environ[env]==self.me[key],'downward_api')
        self.j=Journal(p,role)
        self.errors=0
        self.lock=threading.Lock()
        self.slots=threading.BoundedSemaphore(16)
        self.handlers=[]
    def error(self,kind):
        with self.lock:
            self.errors+=1
        self.j.write('error',reason=kind)
    def receive(self,c,addr):
        try:
            src,=[a for a,b in PAIRS if b==self.role and self.peers[a]['ip']==addr[0]]
            server_token=secrets.token_hex(16)
            stream=None
            buf=bytearray()
            while time.monotonic_ns()<self.j.end+STEP:
                m=frame(c,min(self.j.end+STEP,time.monotonic_ns()+4*NS),buf)
                arrived=clock()
                need(set(m)=={'run','src','dst','mode','seq','nonce','connection','uid'},'frame')
                need(m['run']==self.p['run']and m['src']==src and m['dst']==self.role and
                     m['uid']==self.peers[src]['uid']and m['mode']in MODES,'peer')
                need(type(m['seq'])is int and 0<=m['seq']<4*self.p['duration_s'],'seq')
                for k in ('nonce','connection'):
                    need(len(m[k])==32 and len(bytes.fromhex(m[k]))==16,'token')
                if stream is None:
                    stream=(m['connection'],m['mode'])
                need(stream==(m['connection'],m['mode']),'switch')
                info=dict(message=m,remote_port=addr[1],server_token=server_token)
                self.j.write('received',**info,when=arrived)
                reply=dict(**m,responder=self.me['uid'],server_token=server_token)
                c.settimeout(TIMEOUT/NS)
                c.sendall(text_bytes(reply)+b'\n')
                self.j.write('responded',**info,when=clock())
                if m['mode']=='new':
                    return
        except (ConnectionResetError,TimeoutError,BrokenPipeError)as exc:
            self.j.write('socket_end',remote_port=addr[1],reason=code(exc))
        except Exception as exc:
            self.error(code(exc))
        finally:
            c.close()
            self.slots.release()
    def listen(self,s):
        while time.monotonic_ns()<self.j.end+STEP:
            try:
                c,addr=s.accept()
            except TimeoutError:
                continue
            except OSError:
                self.error('listener')
                break
            if addr[0]not in [self.peers[a]['ip']for a,b in PAIRS if b==self.role]or not self.slots.acquire(False):
                c.close()
                self.error('unexpected_peer_or_capacity')
                continue
            th=threading.Thread(target=self.receive,args=(c,addr),daemon=True)
            self.handlers.append(th)
            th.start()
    def flow(self,dst,mode):
        c=None
        token=None
        sent={}
        buf=bytearray()
        dead=False
        host=self.peers[dst]
        for seq in range(self.p['duration_s']*4):
            due=self.j.at+STEP*seq
            until(due)
            begin=clock()
            deadline=time.monotonic_ns()+TIMEOUT
            stage='prepare'
            local_port=None
            if mode=='new'or token is None:
                token=secrets.token_hex(16)
            req=dict(run=self.p['run'],src=self.role,dst=dst,mode=mode,seq=seq,
                     uid=self.me['uid'],nonce=secrets.token_hex(16),connection=token)
            self.j.write('attempt',message=req,begin=begin,due=due)
            outcome='probe_error'
            try:
                if dead:
                    stage='closed'
                    outcome='closed'
                    continue
                if c is None:
                    c=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                    c.settimeout(TIMEOUT/NS)
                    c.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                    c.bind((self.me['ip'],0))
                    local_port=c.getsockname()[1]
                    stage='connect'
                    self.j.write('connect',message=req,local_port=local_port,when=clock())
                    c.connect((host['ip'],PORT))
                    self.j.write('connected',message=req,local_port=local_port,when=clock())
                local_port=c.getsockname()[1]
                stage='send'
                c.settimeout(max(.001,(deadline-time.monotonic_ns())/NS))
                stamp=clock()
                c.sendall(text_bytes(req)+b'\n')
                self.j.write('sent',message=req,local_port=local_port,when=stamp,after=clock())
                sent[seq]=req
                stage='response'
                while True:
                    reply=frame(c,deadline,buf)
                    arrived=clock()
                    server=reply.pop('server_token')
                    responder=reply.pop('responder')
                    need(reply==sent.pop(reply['seq'])and responder==host['uid'],'response')
                    self.j.write('reply',message=reply,local_port=local_port,when=arrived,
                                 responder=responder,server_token=server)
                    if reply==req:
                        outcome='ok'
                        break
            except Exception as exc:
                outcome=code(exc)
                if outcome=='probe_error':
                    self.error('protocol')
                if mode=='persistent' and (stage!='response'or outcome!='timeout'):
                    dead=True
            finally:
                self.j.write('result',message=req,stage=stage,outcome=outcome,local_port=local_port,when=clock())
                if mode=='new'and c is not None:
                    c.close()
                    c=None
                    sent.clear()
                    buf.clear()
        if c is not None:
            c.close()
    def run(self):
        need(time.monotonic_ns()<self.j.at-STEP,'late_start')
        server=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        server.bind((self.me['ip'],PORT))
        server.listen(16)
        server.settimeout(.1)
        self.j.write('ready',uid=self.me['uid'],node=self.me['node'],ip=self.me['ip'],port=PORT)
        threads=[threading.Thread(target=self.listen,args=(server,))]
        for a,b in PAIRS:
            if a==self.role:
                threads.extend(threading.Thread(target=self.flow,args=(b,m))for m in MODES)
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        server.close()
        for t in self.handlers:
            t.join(.6)
            if t.is_alive():
                self.error('handler_timeout')
        self.j.close(self.errors)

if __name__=='__main__':
    try:
        p=read_plan(sys.argv[1:]==['--loopback-test'])
        Peer(p,os.environ['TRG31_ROLE']).run()
        if os.environ.get('TRG31_HOLD')=='1':
            time.sleep(600)
    except Exception as exc:
        print(type(exc).__name__,file=sys.stderr)
        sys.exit(3)

