"""Twelve bounded clock exchanges. No service token, host mount, storage or clock writes."""
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
import time

def stamp():
    return [time.monotonic_ns(),time.time_ns(),time.monotonic_ns()]

def pack(v):
    return json.dumps(v,separators=(",",":")).encode()

def need(value):
    if not value: raise ValueError("clock-protocol")

def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()

def run():
    role=os.environ["ROLE"]
    addr=ipaddress.IPv4Address(os.environ["ADDRESS"])
    need(addr.is_private and not addr.is_link_local and not addr.is_loopback and not addr.is_unspecified)
    meta=dict(node=digest(os.environ["NODE"]),uid=digest(os.environ["POD_UID"]),role=role)
    rows=[]
    if role=="target":
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*a): pass
            def do_POST(self):
                self.connection.settimeout(2)
                need(self.path=="/offset" and self.headers.get("Content-Length")=="2")
                n=len(rows)
                need(self.headers.get("X-Seq")==str(n) and n<12)
                raw=self.rfile.read(2)
                ts=stamp()
                sender=self.headers.get("X-UID")
                need(raw==b"{}" and sender and len(sender)==36)
                rows.append([n,ts,digest(sender),digest(self.client_address[0])])
                data=pack(dict(ts=ts,seq=n,sha=hashlib.sha256(raw).hexdigest(),peer=meta["uid"]))
                self.send_response(200)
                self.send_header("Content-Length",str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        class Server(http.server.HTTPServer):
            def handle_error(self,*unused):
                raise ValueError("receiver")
        with Server((str(addr),8079),Handler) as server:
            server.timeout=2
            until=time.monotonic()+70
            print("READY",flush=True)
            while len(rows)<12 and time.monotonic()<until:
                server.handle_request()
    else:
        need(role=="probe")
        for i in range(12):
            c=http.client.HTTPConnection(str(addr),8079,timeout=2)
            try:
                c.connect()
                c.auto_open=0
                a=stamp()
                c.request("POST","/offset",b"{}",headers={"X-UID":os.environ["POD_UID"],"X-Seq":str(i)})
                reply=c.getresponse()
                data=reply.read(1024)
                b=stamp()
                ack=json.loads(data)
                need(reply.status==200 and ack["seq"]==i and ack["sha"]==hashlib.sha256(b"{}").hexdigest())
                rows.append([i,a,ack["ts"],b,ack["peer"]])
            finally:
                c.close()
    need(len(rows)==12)
    stop=2 if role=="target" else 4
    peer=rows[0][stop:]
    need(all(r[stop:]==peer for r in rows))
    print(pack(dict(meta,peer=peer,rows=[r[:stop] for r in rows])).decode(),flush=True)

if __name__=="__main__":
    try: run()
    except Exception:
        print("CLOCK_ABORT",flush=True)
        raise SystemExit(2)
