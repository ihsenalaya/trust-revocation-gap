# SPDX-License-Identifier: Apache-2.0
"""Trafic de qualification uniquement. Aucun client Kubernetes, DNS, HTTP externe ou SDK."""
import ipaddress
import hashlib
import json
import os
import re
import secrets
import socket
import sys
import threading
import time

S=1_000_000_000
PERIOD=250_000_000
TIMEOUT=180_000_000
PORT=8080
FLOWS=("target_new","witness_new","target_keep","witness_keep")
ROLES=("target","witness")
mono=time.monotonic_ns


def ensure(ok):
    if not ok:
        raise ValueError("invalid")


def stamp():
    lo=mono()
    utc=time.time_ns()
    hi=mono()
    return dict(mono_lo_ns=lo,utc_ns=utc,mono_hi_ns=hi)


def uid_hash(uid):
    ensure(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",uid) and uid.strip("0-"))
    return hashlib.sha256(uid.encode("ascii")).hexdigest()


def ipv4(text):
    ip=ipaddress.IPv4Address(text)
    ensure(str(ip)==text and any(ip in ipaddress.ip_network(n)
        for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
    return text


def pack(row):
    return json.dumps(row,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")


def stdout(row):
    print(pack(row).decode("ascii"),flush=True)


class Stream:
    def __init__(self,role,uid,emit):
        self.role=role
        self.uid=uid_hash(uid)
        self.session=secrets.token_hex(16)
        self.emit=emit
        self.lock=threading.Lock()
        self.stop=threading.Event()
        self.seq=0

    def event(self,event,**fields):
        with self.lock:
            self.seq+=1
            try:
                self.emit(dict(schema="trg.aks.first.traffic/1",seq=self.seq,event=event,
                    role=self.role,uid_sha256=self.uid,session=self.session,**stamp(),**fields))
            except Exception:
                self.stop.set()
                raise


def bound(sock,end):
    left=end-mono()
    if left<=0:
        raise TimeoutError
    sock.settimeout(left/S)


def send(sock,payload,end):
    bound(sock,end)
    sock.sendall(payload)


def header(sock,end):
    data=b""
    while b"\r\n\r\n" not in data:
        bound(sock,end)
        part=sock.recv(2048)
        if not part:
            raise EOFError
        data+=part
        ensure(len(data)<=4096)
    head,tail=data.split(b"\r\n\r\n",1)
    return head,tail


def request(client,flow,number):
    conn="close" if flow.endswith("_new") else "keep-alive"
    return (f"GET /shop HTTP/1.1\r\nHost: shop.trg.invalid\r\nX-Trg-Session: {client}\r\n"
            f"X-Trg-Flow: {flow}\r\nX-Trg-Number: {number}\r\nConnection: {conn}\r\n\r\n").encode("ascii")


def response(body,keep):
    payload=pack(body)
    conn="keep-alive" if keep else "close"
    return (f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
            f"Cache-Control: no-store\r\nConnection: {conn}\r\n\r\n").encode("ascii")+payload


def serve_connection(log,sock,conn_id,port,limit):
    with sock:
        try:
            for index in range(1,3602):
                ensure(not log.stop.is_set())
                data,tail=header(sock,min(limit,mono()+3*S))
                received=stamp()
                lines=data.decode("ascii").split("\r\n")
                ensure(len(lines)==6 and not tail)
                client=lines[2].removeprefix("X-Trg-Session: ")
                flow=lines[3].removeprefix("X-Trg-Flow: ")
                number=int(lines[4].removeprefix("X-Trg-Number: "))
                ensure(re.fullmatch("[0-9a-f]{32}",client) and flow in FLOWS and
                       flow.startswith(log.role+"_") and 0<number<=14400 and
                       data+b"\r\n\r\n"==request(client,flow,number))
                keep=flow.endswith("_keep")
                facts=dict(number=number,flow=flow,client_session=client,server_conn=conn_id,
                           server_index=index,peer_port=port)
                log.event("received",received=received,**facts)
                body=dict(number=number,flow=flow,client_session=client,role=log.role,
                          uid_sha256=log.uid,server_session=log.session,server_conn=conn_id,
                          server_index=index)
                send(sock,response(body,keep),min(limit,mono()+TIMEOUT))
                log.event("responded",**facts)
                if not keep:
                    return
        except EOFError:
            return
        except (ValueError,TimeoutError,OSError) as exc:
            log.event("connection_end",server_conn=conn_id,cause=type(exc).__name__)


def server(role,uid,emit=stdout):
    ensure(role in ROLES)
    log=Stream(role,uid,emit)
    limit=mono()+750*S
    slots=threading.BoundedSemaphore(16)
    def handler(sock,idx,port):
        try:
            serve_connection(log,sock,idx,port,limit)
        finally:
            slots.release()
    workers=[]
    total=0
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.bind(("0.0.0.0",PORT))
        listener.listen(16)
        log.event("listening",deadline_ns=limit,port=PORT)
        while not log.stop.is_set() and mono()<limit:
            listener.settimeout(min(.25,max(.001,(limit-mono())/S)))
            try:
                sock,addr=listener.accept()
            except TimeoutError:
                continue
            total+=1
            if not slots.acquire(False):
                sock.close()
                log.event("saturated",server_conn=total)
                continue
            workers=[t for t in workers if t.is_alive()]
            thread=threading.Thread(target=handler,args=(sock,total,addr[1]),daemon=True)
            workers.append(thread)
            thread.start()
    log.stop.set()
    for thread in workers:
        thread.join(timeout=max(0,(limit+S-mono())/S))
    log.event("server_end",connections=total,drained=not any(t.is_alive() for t in workers))


def read_response(sock,end,expected):
    head,data=header(sock,end)
    lines=head.split(b"\r\n")
    ensure(len(lines)==5 and lines[0]==b"HTTP/1.1 200 OK" and lines[2].startswith(b"Content-Length: "))
    length=int(lines[2].split(b": ")[1])
    ensure(0<length<1024)
    while len(data)<length:
        bound(sock,end)
        part=sock.recv(length-len(data))
        if not part:
            raise EOFError
        data+=part
    row=json.loads(data)
    ensure(type(row) is dict and set(row)==set(expected)|{"server_session","server_conn","server_index"})
    ensure(all(type(row[n]) is type(v) and row[n]==v for n,v in expected.items()))
    ensure(type(row["server_session"]) is str and re.fullmatch("[0-9a-f]{32}",row["server_session"]))
    ensure(all(type(row[n]) is int and row[n]>0 for n in ("server_conn","server_index")))
    ensure(head+b"\r\n\r\n"+data==response(row,expected["flow"].endswith("_keep")))
    return row


class Flow:
    def __init__(self,log,flow,host,peer):
        self.log=log
        self.flow=flow
        self.host=host
        self.peer=peer
        self.role=flow.split("_")[0]
        self.sock=None
        self.conn=0
        self.remote=None
        self.last_good=None
        self.prev=None

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock=None
        self.remote=None

    def once(self,tick,scheduled):
        number=tick*4+FLOWS.index(self.flow)+1
        start=stamp()
        instant=start["mono_hi_ns"]
        gap=None if self.prev is None else instant-self.prev
        late=instant-scheduled
        fresh=self.sock is None
        row=dict(flow=self.flow,number=number,tick=tick,scheduled_ns=scheduled,start=start,
                 lag_ns=late,gap_ns=gap,peer_uid_sha256=self.peer,fresh=fresh)
        if late>=PERIOD:
            self.log.event("sample",**row,status="skipped",phase="schedule",attempted=False)
            return False
        self.prev=instant
        limit=instant+TIMEOUT
        phase="connect"
        status="probe_error"
        try:
            if fresh:
                self.conn+=1
                self.sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                self.sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                bound(self.sock,limit)
                self.sock.connect((self.host,PORT))
                row["connected"]=stamp()
            phase="send"
            row["local_port"]=self.sock.getsockname()[1]
            row["send_start"]=stamp()
            send(self.sock,request(self.log.session,self.flow,number),limit)
            row["sent"]=stamp()
            phase="response"
            expected=dict(number=number,flow=self.flow,role=self.role,client_session=self.log.session,
                          uid_sha256=self.peer)
            answer=read_response(self.sock,limit,expected)
            row["received"]=stamp()
            phase="verify"
            remote=(answer["server_session"],answer["server_conn"])
            index=answer["server_index"]
            row.update(server_session=remote[0],server_conn=remote[1],server_index=index)
            ensure((fresh and index==1) or (not fresh and self.remote==(remote,index-1)))
            self.remote=(remote,index)
            row["server_changed"]=self.last_good is not None and self.last_good!=remote[0]
            self.last_good=remote[0]
            status="ok" if row["received"]["mono_hi_ns"]<=limit else "late"
        except TimeoutError:
            status="timeout"
        except ConnectionRefusedError:
            status="refused"
        except (ConnectionResetError,BrokenPipeError,EOFError):
            status="closed"
        except (ValueError,TypeError):
            status="invalid_reply"
        except OSError as exc:
            status="io_error"
            row["errno"]=exc.errno
        finally:
            finish=stamp()
            if self.sock is not None and "local_port" not in row:
                try:
                    row["local_port"]=self.sock.getsockname()[1]
                except OSError:
                    pass
            if status!="ok" or self.flow.endswith("_new"):
                self.close()
        self.log.event("sample",**row,status=status,phase=phase,attempted=True,client_conn=self.conn,
                       end=finish,elapsed_ns=finish["mono_hi_ns"]-instant)
        return status=="ok" and not row["server_changed"] and (gap is None or gap<=2*PERIOD)


def client(uid,target_ip,target_uid,witness_ip,witness_uid,emit=stdout,duration_s=130):
    ensure(type(duration_s) is int and 110<=duration_s<=300)
    ensure(len({uid_hash(u) for u in (uid,target_uid,witness_uid)})==3 and target_ip!=witness_ip)
    peers={"target":(ipv4(target_ip),uid_hash(target_uid)),"witness":(ipv4(witness_ip),uid_hash(witness_uid))}
    log=Stream("client",uid,emit)
    origin=mono()+500_000_000
    ticks=duration_s*4
    log.event("planned",origin_ns=origin,ticks=ticks,period_ns=PERIOD,timeout_ns=TIMEOUT,
              flows=list(FLOWS),peer_uids={r:v[1] for r,v in peers.items()})
    lock=threading.Lock()
    complete={}
    counts={}
    def run(flow):
        channel=Flow(log,flow,*peers[flow.split("_")[0]])
        baseline=True
        successes=0
        try:
            for tick in range(ticks):
                due=origin+tick*PERIOD
                if log.stop.wait(max(0,(due-mono())/S)):
                    break
                ok=channel.once(tick,due)
                successes+=int(ok)
                if tick<120:
                    baseline=baseline and ok
                if tick==119:
                    with lock:
                        complete[flow]=baseline
            with lock:
                counts[flow]=successes
        except Exception as exc:
            log.stop.set()
            log.event("worker_error",flow=flow,cause=type(exc).__name__)
        finally:
            channel.close()
    pool=[threading.Thread(target=run,args=(f,)) for f in FLOWS]
    for thread in pool:
        thread.start()
    log.stop.wait(max(0,(origin+30*S-mono())/S))
    with lock:
        ready=len(complete)==4 and all(complete.values()) and not log.stop.is_set()
        log.event("baseline_ready" if ready else "baseline_failed",valid_flows=dict(complete))
    for thread in pool:
        thread.join()
    log.event("client_end",completed=len(counts)==4 and not log.stop.is_set(),valid_counts=counts)
    ensure(ready and len(counts)==4 and not log.stop.is_set())


if __name__=="__main__":
    try:
        [role]=sys.argv[1:]
        e=os.environ
        if role=="client":
            client(e["POD_UID"],e["TARGET_IP"],e["TARGET_UID"],e["WITNESS_IP"],e["WITNESS_UID"],
                   duration_s=int(e.get("DURATION_S","130")))
        else:
            server(role,e["POD_UID"])
    except Exception:
        raise SystemExit(2)
