"""One private self-contained HTTP peer. No API credentials, DNS, retries or redirects."""
import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

STEP=250_000_000
TIMEOUT=180_000_000
now=time.monotonic_ns
def stamp():
    return [now(),time.time_ns(),now()]

def clocks():
    return [Path("/proc/sys/kernel/random/boot_id").read_text().strip(),os.readlink("/proc/self/ns/time")]

def msg(*args):
    print(json.dumps(args,separators=(",",":")),flush=True)

def trace(run,role,typ,number):
    return f"{run}/{role}/{typ}/{number}"

def body(uid,tag):
    return (uid+" "+tag+"\n").encode("ascii")

def packet(ip,uid,tag):
    """The absolute deadline covers connect, send, first byte and body."""
    start=stamp()
    limit=start[0]+TIMEOUT
    port=0
    mark=""
    result="io"
    def arm():
        budget=limit-now()
        if budget<=0:raise TimeoutError()
        s.settimeout(budget/1e9)
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        try:
            s.bind(("0.0.0.0",0))
            port=s.getsockname()[1]
            arm()
            s.connect((ip,8080))
            arm()
            s.sendall(("GET /shop HTTP/1.1\r\nHost: shop.trg.invalid\r\nX-Trace: "+tag+
                       "\r\nConnection: close\r\n\r\n").encode("ascii"))
            raw=b""
            while len(raw)<=4096:
                arm()
                b=s.recv(4097-len(raw))
                if not b:break
                raw+=b
            head,sep,data=raw.partition(b"\r\n\r\n")
            mark=hashlib.sha256(data).hexdigest()[:32]
            result="ok" if (sep and head.startswith(b"HTTP/1.0 200 ") and
                b"\r\nContent-Length: "+str(len(data)).encode()+b"\r\n" in head+b"\r\n" and data==body(uid,tag)) else "invalid"
        except TimeoutError:
            result="timeout"
        except ConnectionRefusedError:
            result="refused"
        except OSError:
            result="io"
        end=now()
    if result=="ok" and end>limit:result="late"
    return [*start,end,port,result,mark]

def service(run,role,uid,handled):
    class Service(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(.18)
            super().setup()
        def do_GET(self):
            tag=self.headers.get("X-Trace","")
            if (self.path!="/shop" or self.headers.get("Host")!="shop.trg.invalid"
                or not re.fullmatch(run+"/"+role+"/(health|client)/[0-9]{1,4}",tag)):
                self.send_error(404)
                return
            data=body(uid,tag)
            received=now()
            success=False
            try:
                self.send_response(200)
                self.send_header("Content-Length",str(len(data)))
                self.send_header("Connection","close")
                self.end_headers()
                self.wfile.write(data)
                success=True
            except OSError:
                pass
            finally:
                handled.append([tag,*self.client_address,received,now(),success])
        def log_message(self,*args):pass
    class HTTP(ThreadingHTTPServer):
        daemon_threads=False
        def handle_error(self,*args):handled.append(["server-error"])
    return HTTP(("0.0.0.0",8080),Service)

def emit_chunk(kind,rows):
    data=json.dumps(rows,separators=(",",":")).encode()
    msg(kind,len(rows),base64.b64encode(zlib.compress(data)).decode())

def main():
    run,role=sys.argv[1:3]
    assert re.fullmatch(r"trg32-p2-[0-9]{2}",run) and role in ("client","target","witness")
    uid=os.environ["SELF_UID"]
    peers=json.loads(sys.argv[3])
    served=[]
    http=None
    if role=="client":
        assert set(peers)=={"target","witness"}
        for ip,remote in peers.values():
            v=ipaddress.IPv4Address(ip)
            assert v.is_private and not (v.is_loopback or v.is_link_local or v.is_unspecified or v.is_multicast)
            assert re.fullmatch("[0-9a-f-]{36}",remote)
        assert len({v[0] for v in peers.values()})==2
        flow=["target","witness"]
        typ="client"
    else:
        assert peers=={}
        peers={role:["127.0.0.1",uid]}
        flow=[role]
        typ="health"
        http=service(run,role,uid,served)
        thread=threading.Thread(target=http.serve_forever,args=(.05,),daemon=True)
        thread.start()
    t0=now()
    msg("start",run,role,uid,os.environ["SELF_IP"],clocks(),t0,peers)
    number=0
    pending=[]
    count=0
    consecutive=0
    baseline=False
    stop=Path("/state/stop")
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(flow)) as pool:
        while number<720 and not stop.exists():
            due=t0+STEP*number
            while now()<due:time.sleep(max(0,(due-now())/1e9))
            jobs=[pool.submit(packet,*peers[r],trace(run,r,typ,number)) for r in flow]
            sample=[future.result() for future in jobs]
            pending.append([number,*sample])
            count+=1
            if len(pending)==16:
                emit_chunk("samples",pending)
                pending=[]
            consecutive=(consecutive+1) if all(r[5]=="ok" for r in sample) else 0
            if not baseline and consecutive>=8:
                msg("baseline",number)
                baseline=True
            number=max(number+1,(now()-t0+STEP-1)//STEP)
    if pending:emit_chunk("samples",pending)
    if http:
        http.shutdown()
        thread.join()
        http.server_close()
        for i in range(0,len(served),32):emit_chunk("served",served[i:i+32])
    msg("end",count,len(served),stop.exists(),stamp())

if __name__=="__main__":main()
