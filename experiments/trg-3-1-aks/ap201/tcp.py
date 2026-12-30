# SPDX-License-Identifier: Apache-2.0
"""Qualification TCP interne. Aucun accès API, DNS, HTTP ou stockage.

Quatre couples orientés, chacun neuf et persistant. Une seule ouverture possible
par flux persistant. Les réponses tardives gardent leur numéro d'origine.
L'appelant vérifie la provenance des trois Pods et fournit une file emit bornée.
"""
from collections import Counter
import hashlib
import ipaddress
import re
import secrets
import socket
import struct
import threading
import time

S=1_000_000_000
MAIN_TICKS=320
RECOVERY_TICKS=80
RESET=4*S
CAL=False
TICKS=MAIN_TICKS+RECOVERY_TICKS
PERIOD=250_000_000
TIMEOUT=180_000_000
DRAIN=500_000_000
PORT=8080
ROLES=("client","target","witness")
PAIRS={"in":("client","target"),"out":("target","client"),
       "win":("client","witness"),"wout":("witness","client")}
FLOWS=tuple(prefix+"_"+mode for prefix in PAIRS for mode in ("new","keep"))
# Identifiant (incluant le flux), nonce, session et SHA-256 du Pod émetteur.
# La réponse inclut aussi le numéro du socket accepté par le destinataire.
REQUEST=struct.Struct("!I16s16s32s")
REPLY=struct.Struct("!I16s16s32sI")
now=time.monotonic_ns


def check(ok):
    if not ok:
        raise ValueError("unverified_tcp")


def stamp():
    return [now(),time.time_ns(),now()]


def alias(uid):
    check(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",uid) and uid.strip("0-"))
    return hashlib.sha256(uid.encode("ascii")).digest()


def private(ip):
    x=ipaddress.IPv4Address(ip)
    check(str(x)==ip and any(x in ipaddress.ip_network(n)
        for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
    return ip


def info(number,nonce):
    check(1<=number<=TICKS*8 and nonce[:4]==struct.pack("!I",number))
    tick,index=divmod(number-1,8)
    flow=FLOWS[index]
    return dict(flow=flow,number=number,nonce=nonce.hex(),tick=tick,
                conn=index+1+(0 if tick<MAIN_TICKS else MAIN_TICKS*8) if flow.endswith("_keep") else number)


def limit(sock,end):
    left=end-now()
    if left<=0:
        raise TimeoutError
    sock.settimeout(left/S)


def take(sock,size,buf,end):
    # Préserver un préfixe de trame lors d'un timeout de lecture.
    while len(buf)<size:
        limit(sock,end)
        part=sock.recv(size-len(buf))
        if not part:
            raise EOFError
        buf.extend(part)
    value=bytes(buf)
    buf.clear()
    return value


def transmit(sock,frame,end):
    offset=0
    while offset<len(frame):
        try:
            limit(sock,end)
            sent=sock.send(frame[offset:])
        except TimeoutError:
            if offset:
                # Ne jamais ajouter une nouvelle trame à une trame tronquée.
                raise BrokenPipeError from None
            raise
        if not sent:
            raise BrokenPipeError
        offset+=sent


class Trial:
    def __init__(self,role,uid,endpoints,emit):
        check(role in ROLES and set(endpoints)==set(ROLES) and endpoints[role]["uid"]==uid)
        self.ips={r:private(obj["ip"]) for r,obj in endpoints.items()}
        self.ids={r:alias(obj["uid"]) for r,obj in endpoints.items()}
        check(len(set(self.ips.values()))==len(set(self.ids.values()))==3)
        self.role=role
        self.uid=self.ids[role]
        self.session=secrets.token_bytes(16)
        self.emit=emit
        self.seq=0
        self.lock=threading.Lock()
        self.state=threading.Lock()
        self.cancel=threading.Event()
        self.counts={}
        self.seen=set()
        self.links={}
        self.sessions={}
        self.accepted=0
        self.saturated=0

    def event(self,event,**fields):
        with self.lock:
            self.seq+=1
            try:
                self.emit(dict(schema="trg.aks.ap201.tcp/1",event=event,seq=self.seq,
                    role=self.role,uid_sha256=self.uid.hex(),session=self.session.hex(),instant=stamp(),**fields))
            except Exception:
                self.cancel.set()
                raise

    def bind_peer(self,peer,session):
        with self.state:
            check(self.sessions.setdefault(peer,session)==session)

    def serve(self,sock,port,peer,conn):
        buf=bytearray()
        previous=0
        pinned=None
        with sock:
            try:
                sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                while not self.cancel.is_set() and now()<self.until:
                    frame=take(sock,REQUEST.size,buf,self.until)
                    at=stamp()
                    number,nonce,session,digest=REQUEST.unpack(frame)
                    data=info(number,nonce)
                    flow=data["flow"]
                    check(PAIRS[flow.split("_")[0]]==(peer,self.role) and digest==self.ids[peer])
                    self.bind_peer(peer,session)
                    check(number>previous and (pinned is None or pinned==flow))
                    pinned=flow
                    previous=number
                    with self.state:
                        check(number not in self.seen and self.links.setdefault((peer,data["conn"]),conn)==conn)
                        self.seen.add(number)
                    data.update(peer_conn=conn,peer_session=session.hex(),peer_uid_sha256=digest.hex(),peer_port=port)
                    self.event("received",received=at,**data)
                    reply=REPLY.pack(0 if CAL and number==81 else number,nonce,self.session,self.uid,conn)
                    try:
                        transmit(sock,reply,min(self.until,now()+TIMEOUT))
                    except TimeoutError:
                        self.event("response_timeout",**data)
                    else:
                        self.event("responded",sent=stamp(),**data)
                    if flow.endswith("_new"):
                        return
            except EOFError:
                return
            except (ValueError,OSError) as exc:
                if now()<self.until:
                    self.event("server_error",peer_conn=conn,cause=type(exc).__name__)

    def listen(self,listener):
        workers=[]
        try:
            with listener:
                while now()<self.until and not self.cancel.is_set():
                    listener.settimeout(max(.001,min(.1,(self.until-now())/S)))
                    try:
                        sock,addr=listener.accept()
                    except TimeoutError:
                        continue
                    self.accepted+=1
                    workers=[w for w in workers if w.is_alive()]
                    peer=next((r for r in ROLES if addr[0]==self.ips[r]),None)
                    if (peer,self.role) not in PAIRS.values() or len(workers)>=24:
                        sock.close()
                        self.saturated+=1
                        self.event("listener_reject",peer_conn=self.accepted)
                        continue
                    worker=threading.Thread(target=self.serve,
                        args=(sock,addr[1],peer,self.accepted),daemon=True)
                    workers.append(worker)
                    worker.start()
        except Exception as exc:
            self.cancel.set()
            self.event("listener_failure",cause=type(exc).__name__)
        finally:
            for worker in workers:
                worker.join(timeout=max(0,(self.until+S-now())/S))
            if any(w.is_alive() for w in workers):
                self.cancel.set()


class Channel:
    def __init__(self,test,flow,peer):
        self.test=test
        self.flow=flow
        self.rank=FLOWS.index(flow)+1
        self.peer=peer
        self.keep=flow.endswith("_keep")
        self.sock=None
        self.peer_conn=None
        self.peer_session=None
        self.pending={}
        self.buf=bytearray()
        self.last=None
        self.port=None
        self.sent_count=0

    def close(self):
        if self.sock is not None:
            self.sock.close()
        self.sock=None
        self.pending.clear()
        self.buf.clear()

    def peer_fields(self):
        return dict(peer_uid_sha256=self.test.ids[self.peer].hex(),
                    peer_session=self.peer_session,peer_conn=self.peer_conn,local_port=self.port)

    def read(self,wanted,end):
        while True:
            frame=take(self.sock,REPLY.size,self.buf,end)
            at=stamp()
            n,nonce,session,digest,remote=REPLY.unpack(frame)
            check(n in self.pending and self.pending[n]==nonce and digest==self.test.ids[self.peer]
                  and remote>0 and (self.peer_conn is None or self.peer_conn==remote))
            self.test.bind_peer(self.peer,session)
            self.peer_conn=remote
            self.peer_session=session.hex()
            del self.pending[n]
            if n==wanted:
                return at
            check(wanted is None or n<wanted)
            self.test.event("late_response",received=at,**info(n,nonce),**self.peer_fields())
            if wanted is None and not self.pending:
                return None

    def slot(self,tick,due):
        number=tick*8+self.rank
        nonce=struct.pack("!I",number)+secrets.token_bytes(12)
        if tick==MAIN_TICKS:
            self.close()
            self.last=None
        fresh=not self.keep or tick==0 or (tick>=MAIN_TICKS and self.sock is None and not getattr(self,'post_link',False))
        if fresh:
            self.peer_conn=None
            self.peer_session=None
            self.port=None
        start=stamp()
        instant=start[2]
        end=instant+TIMEOUT
        gap=None if self.last is None else instant-self.last
        row=dict(**info(number,nonce),fresh=fresh,start=start,scheduled_ns=due,
                 lag_ns=instant-due,gap_ns=gap,attempted=False,
                 connected=None,send_start=None,sent=None,received=None)
        phase="schedule"
        status="skipped"
        try:
            if instant-due>=PERIOD:
                pass
            elif not fresh and self.sock is None:
                phase="persistent_lost"
                status="closed"
            else:
                row["attempted"]=True
                self.last=instant
                if fresh:
                    phase="connect"
                    self.sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                    self.sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                    self.sock.bind((self.test.ips[self.test.role],0))
                    self.port=self.sock.getsockname()[1]
                    limit(self.sock,end)
                    self.sock.connect((self.test.ips[self.peer],PORT))
                    row["connected"]=stamp()
                    if tick>=MAIN_TICKS:self.post_link=True
                phase="send"
                data=REQUEST.pack(number,nonce,self.test.session,self.test.uid)
                row["send_start"]=stamp()
                transmit(self.sock,data,end)
                self.pending[number]=nonce
                self.sent_count+=1
                row["sent"]=stamp()
                phase="response"
                row["received"]=self.read(number,end)
                status="ok" if row["received"][2]<=end else "late"
        except TimeoutError:
            status="timeout"
        except ConnectionRefusedError:
            status="refused"
        except (ConnectionResetError,BrokenPipeError,EOFError):
            status="closed"
        except ValueError:
            status="invalid"
        except OSError as exc:
            status="io_error"
            row["errno"]=exc.errno
        finish=stamp()
        row.update(end=finish,elapsed_ns=finish[2]-instant,phase=phase,status=status,**self.peer_fields())
        if not self.keep or status not in ("ok","timeout","late","skipped") or phase=="connect":
            self.close()
        self.test.event("sample",**row)
        return status

    def run(self):
        stats=Counter()
        try:
            for tick in range(TICKS):
                due=self.test.origin+tick*PERIOD+(RESET if tick>=MAIN_TICKS else 0)
                if self.test.cancel.wait(max(0,(due-now())/S)):
                    break
                stats[self.slot(tick,due)]+=1
            if self.keep and self.sock is not None and self.pending and not self.test.cancel.is_set():
                try:
                    self.read(None,self.test.until)
                except (TimeoutError,EOFError):
                    pass
                except (ValueError,OSError) as exc:
                    self.test.event("drain_error",flow=self.flow,cause=type(exc).__name__)
        except Exception as exc:
            self.test.cancel.set()
            self.test.event("worker_failure",flow=self.flow,cause=type(exc).__name__)
        finally:
            self.close()
            with self.test.state:
                self.test.counts[self.flow]=dict(stats)


def exercise(role,uid,endpoints,emit,start_ns):
    """start_ns UTC absolu futur. Un appel unique par rôle dans le Pod attendu."""
    test=Trial(role,uid,endpoints,emit)
    check(type(start_ns) is int)
    outgoing={flow:PAIRS[flow.split("_")[0]][1] for flow in FLOWS if PAIRS[flow.split("_")[0]][0]==role}
    sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind((test.ips[role],PORT))
        sock.listen(24)
        anchor=stamp()
        check(0<start_ns-anchor[1]<=30*S and anchor[2]-anchor[0]<=5_000_000)
        test.origin=(anchor[0]+anchor[2])//2+start_ns-anchor[1]
        test.until=test.origin+TICKS*PERIOD+DRAIN+(0 if CAL else RESET)
        test.event("planned",start_ns=start_ns,anchor=anchor,origin_ns=test.origin,
            ticks=TICKS,main_ticks=MAIN_TICKS,recovery_ticks=RECOVERY_TICKS,
            period_ns=PERIOD,timeout_ns=TIMEOUT,flows=list(outgoing),port=PORT,
            peer_uids={r:test.ids[r].hex() for r in ROLES if r!=role})
        server=threading.Thread(target=test.listen,args=(sock,),daemon=True)
        server.start()
    except Exception:
        sock.close()
        raise
    channels=[threading.Thread(target=Channel(test,f,p).run,daemon=True) for f,p in outgoing.items()]
    for task in channels:
        task.start()
    for task in channels+[server]:
        task.join(timeout=max(0,(test.until+2*S-now())/S))
    complete=(not test.cancel.is_set() and not any(t.is_alive() for t in channels+[server])
              and set(test.counts)==set(outgoing) and all(sum(d.values())==TICKS for d in test.counts.values()))
    test.cancel.set()
    test.event("end",completed=complete,counts=test.counts,accepted=test.accepted,
               rejected=test.saturated,received_count=len(test.seen))
    check(complete)

def calibrate(role,uid,peers,emit,start):
    global CAL, TICKS, MAIN_TICKS, RECOVERY_TICKS
    saved=TICKS, MAIN_TICKS, RECOVERY_TICKS
    try:
        CAL=True
        TICKS=MAIN_TICKS=12
        RECOVERY_TICKS=0
        def diagnostic(row):
            row['calibration']=True
            emit(row)
        exercise(role,uid,peers,diagnostic,start)
    finally:
        CAL=False
        TICKS, MAIN_TICKS, RECOVERY_TICKS=saved
