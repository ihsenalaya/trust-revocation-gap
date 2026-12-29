"""Supplementary traffic inside the approved harness. No dial, listen, reconnect or shell.
Each socket is connected by the harness *before* t0. The four reference HTTP flows stay separate.
"""
from hashlib import sha256
import socket
import struct
import time

# mode -> (code, transport, destination port, period ms, deadline ms)
MODES={"tcp_session":(1,"TCP",18081,1000,180),
       "continuous":(2,"TCP",18082,50,40),
       "udp":(3,"UDP",18083,250,180)}
FRAME=struct.Struct("!8sBQ32s15s")
MAGIC=b"TRG3-P2!"
MAX_NS=105_000_000_000


def must(condition):
    if not condition:
        raise ValueError("unverified traffic")


def tag(attempt,client_uid,dest_uid):
    values=(attempt,client_uid,dest_uid)
    must(client_uid!=dest_uid and all(isinstance(s,str) and s and "\x00" not in s for s in values))
    # Correlation only. The operator independently verifies the UIDs and Pod bindings.
    return sha256("\x00".join(values).encode()).digest()


def frame(mode,seq,cookie,ack=False):
    must(type(seq) is int and seq>=0 and len(cookie)==32)
    return FRAME.pack(MAGIC,MODES[mode][0]+(128 if ack else 0),seq,cookie,b"\x00"*15)


def unpack(mode,data,cookie,ack):
    must(len(data)==FRAME.size)
    seq=FRAME.unpack(data)[2]
    must(data==frame(mode,seq,cookie,ack))
    return seq


def respond(mode,data,cookie):
    seq=unpack(mode,data,cookie,False)
    return frame(mode,seq,cookie,True)


class Session:
    def __init__(self,mode,cookie,conn):
        self.mode,self.cookie,self.conn=mode,cookie,conn
        self.seq=0
        self.buffer=b""
        self.last_ack=-1
        self.terminal=False
        self.peer=conn.getpeername()
        self.local=conn.getsockname()
        self.fd=conn.fileno()
        self.created=time.time_ns()
        self.reference=sha256(cookie+mode.encode()+str(self.created).encode()).hexdigest()

    def check_peer(self,ip):
        must(self.peer==(ip,MODES[self.mode][2]) and self.conn.family==socket.AF_INET)
        stream=MODES[self.mode][1]=="TCP"
        must(self.conn.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)==
             (socket.SOCK_STREAM if stream else socket.SOCK_DGRAM))
        return self.local[1]

    def _read(self,until):
        remaining=until-time.monotonic_ns()
        if remaining<=0:
            raise TimeoutError
        self.conn.settimeout(remaining/1e9)
        if self.mode=="udp":
            return self.conn.recv(FRAME.size+1)
        part=self.conn.recv(FRAME.size-len(self.buffer))
        if not part:
            raise EOFError
        self.buffer+=part
        if len(self.buffer)<FRAME.size:
            return None
        result,self.buffer=self.buffer,b""
        return result

    def tick(self):
        must(not self.terminal)
        seq=self.seq
        self.seq+=1
        utc=time.time_ns()
        start=time.monotonic_ns()
        until=start+MODES[self.mode][4]*1_000_000
        stale=0
        sent=False
        try:
            must(self.conn.fileno()==self.fd and self.conn.getsockname()==self.local and
                 self.conn.getpeername()==self.peer)
            payload=frame(self.mode,seq,self.cookie)
            self.conn.settimeout(MODES[self.mode][4]/1000)
            if self.mode=="udp":
                must(self.conn.send(payload)==len(payload))
            else:
                self.conn.sendall(payload)
            sent=True
            while True:
                data=self._read(until)
                if data is None:
                    continue
                reply=unpack(self.mode,data,self.cookie,True)
                must(reply<=seq)
                if reply<seq:
                    stale+=1
                    continue
                must(reply>self.last_ack)
                self.last_ack=reply
                status="OK" if time.monotonic_ns()<=until else "LATE"
                break
        except TimeoutError:
            status="TIMEOUT" if sent else "WRITE_UNCERTAIN"
            self.terminal=not sent
        except EOFError:
            status="EOF"
            self.terminal=True
        except ValueError:
            status="MISMATCH"
            self.terminal=True
        except OSError:
            status="TRANSPORT_ERROR"
            self.terminal=True
        return dict(session=self.reference,mode=self.mode,seq=seq,established_by_ns=self.created,
                    start_ns=utc,end_ns=time.time_ns(),start_mono_ns=start,end_mono_ns=time.monotonic_ns(),
                    status=status,stale_replies=stale,terminal=self.terminal,send_completed=sent)


def stream(session,ip,stop,emit):
    """Emit every observation. An irrecoverable close ends this series."""
    session.check_peer(ip)
    period=MODES[session.mode][3]*1_000_000
    base=time.monotonic_ns()
    next_time=base
    while not session.terminal and not stop.is_set() and next_time-base<MAX_NS:
        if stop.wait(max(0,(next_time-time.monotonic_ns())/1e9)):
            break
        result=session.tick()
        result["lag_ns"]=result["start_mono_ns"]-next_time
        emit(result)
        next_time+=period
        if time.monotonic_ns()>=next_time+period:
            # A stalled schedule is a defect. Do not send a catch-up burst.
            break


def summarize(rows,t0,withdrawal=None):
    """No policy inference. A failed series is never silently replaced by a fresh socket."""
    first=rows[0]
    mode=first["mode"]
    gap=2*MODES[mode][3]*1_000_000
    for i,r in enumerate(rows):
        must((r["mode"],r["session"],r["seq"],r["established_by_ns"])==
             (mode,first["session"],i,first["established_by_ns"]))
        must(first["established_by_ns"]<=r["start_ns"]<=r["end_ns"] and
             r["start_mono_ns"]<=r["end_mono_ns"])
        must(r["status"] in ("OK","TIMEOUT","LATE","EOF","MISMATCH","WRITE_UNCERTAIN","TRANSPORT_ERROR"))
        must(r["terminal"] is (r["status"] in ("EOF","MISMATCH","WRITE_UNCERTAIN","TRANSPORT_ERROR")))
        if i:
            prev=rows[i-1]
            must(not prev["terminal"] and prev["end_ns"]<=r["start_ns"] and
                 prev["end_mono_ns"]<=r["start_mono_ns"] and
                 0<r["start_mono_ns"]-prev["start_mono_ns"]<=gap)
    lo,hi=t0
    before=[r for r in rows if r["end_ns"]<lo]
    must(lo<=hi and len(before)>=5 and hi-before[-1]["end_ns"]<=gap
         and all(p["status"]=="OK" for p in before[-5:]))
    active=[r for r in rows if hi<r["start_ns"] and r["end_ns"]<=lo+60*10**9]
    ok=[r for r in active if r["status"]=="OK"]
    bad=next((r for r in active if r["status"]!="OK"),None)
    restored=None
    if withdrawal:
        d0,d1=withdrawal
        must(hi+60*10**9<=d0<=d1)
        run=0
        for r in rows:
            if d1<r["start_ns"] and r["end_ns"]<=d0+15*10**9:
                run=run+1 if r["status"]=="OK" else 0
                if run==5:
                    restored=r["end_ns"]
                    break
    return dict(mode=mode,total=len(active),ok=len(ok),
                first_non_ok_ns=bad["end_ns"] if bad else None,
                last_ok_ns=ok[-1]["end_ns"] if ok else None,
                terminal=rows[-1]["status"] if rows[-1]["terminal"] else None,
                full_window=bool(active and active[0]["start_ns"]-lo<=gap and
                                 hi+60*10**9-active[-1]["end_ns"]<=gap),
                same_session_restored_ns=restored)


class Receiver:
    """One pre-bound peer only. The caller supplies and retains the socket and its lifetime."""
    def __init__(self,mode,cookie,conn):
        self.mode,self.cookie,self.conn=mode,cookie,conn
        self.peer=conn.getpeername()
        self.pending=b""
        self.last=-1

    def once(self):
        must(self.conn.getpeername()==self.peer)
        if self.mode=="udp":
            data=self.conn.recv(FRAME.size+1)
        else:
            while len(self.pending)<FRAME.size:
                block=self.conn.recv(FRAME.size-len(self.pending))
                if not block:
                    raise EOFError
                self.pending+=block
            data,self.pending=self.pending,b""
        received=time.time_ns()
        seq=unpack(self.mode,data,self.cookie,False)
        if self.mode!="udp":
            must(seq==self.last+1)
        self.last=seq
        reply=respond(self.mode,data,self.cookie)
        if self.mode=="udp":
            must(self.conn.send(reply)==len(reply))
        else:
            self.conn.sendall(reply)
        return dict(mode=self.mode,seq=seq,received_ns=received,sent_ns=time.time_ns())
