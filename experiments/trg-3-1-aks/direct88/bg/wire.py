"""One-shot synthetic reachability controls. No cloud requests or credentials."""
import errno
import hashlib
import ipaddress
import json
import os
import socket
import socketserver
import sys
import threading
import time

def run():
    config=json.loads(os.environ["SCOPE"])
    role=config["role"]
    run=config["run"]
    def ticket(dest,port):
        return ("BG-PROBE:"+run+":"+dest+":"+str(port)+"\n").encode()
    def report(event,**body):
        print(json.dumps(dict(event=event,role=role,run=run,mono=time.monotonic_ns(),**body),
                         sort_keys=True,separators=(",",":")),flush=True)

    if role in ("sink","cross"):
        class Reply(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(1.0)
                data=self.request.recv(128)
                if data==ticket(role,self.server.server_address[1]):
                    self.request.sendall(b"OK "+data)
                    report("reply",port=self.server.server_address[1])
        for port in ([8080,8081] if role=="sink" else [8080]):
            listener=socketserver.ThreadingTCPServer(("0.0.0.0",port),Reply)
            listener.daemon_threads=True
            threading.Thread(target=listener.serve_forever,daemon=True).start()
        report("listening")
        time.sleep(420)
        return
    if role not in ("blue","green","witness"):
        raise ValueError("role")
    targets=[("sink",8080,True),("sink",8081,role=="witness"),("cross",8080,role=="witness")]
    if role!="witness":
        targets.append(("metadata",80,False))
    if os.path.exists("/var/run/secrets/kubernetes.io/serviceaccount/token") or any(k.startswith("AZURE_") for k in os.environ):
        raise ValueError("unexpected identity")
    report("begin",binding=config["binding"])
    seq=0
    violations=0
    unknown=0
    for i in range(3):
        for dest,port,allow in targets:
            seq+=1
            if dest=="metadata":
                # Never send application data, a metadata header, HTTP or any request for identity.
                address="169.254.169.254"
            else:
                address=config[dest]
                if not ipaddress.IPv4Address(address).is_private or ipaddress.IPv4Address(address).is_link_local:
                    raise ValueError("unscoped")
            a=time.monotonic_ns()
            stage="connect"
            observed="unknown"
            try:
                with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
                    s.settimeout(.75)
                    s.connect((address,port))
                    stage="connected"
                    observed="connected"
                    if dest!="metadata":
                        data=ticket(dest,port)
                        s.sendall(data)
                        body=b""
                        while len(body)<len(data)+3:
                            chunk=s.recv(128)
                            if not chunk:
                                break
                            body+=chunk
                        if body==b"OK "+data:
                            observed="echo"
            except TimeoutError:
                observed="timeout" if stage=="connect" else "connected"
            except OSError as exc:
                observed=("errno-"+str(exc.errno)) if stage=="connect" else "connected"
            verdict=("FAIL" if not allow and observed in ("connected","echo") else "PASS"
                     if allow and observed=="echo" or not allow and observed=="timeout" else "INCONCLUSIVE")
            violations+=int(verdict=="FAIL")
            unknown+=int(verdict=="INCONCLUSIVE")
            report("sample",seq=seq,cycle=i+1,dest=dest,port=port,allow=allow,observed=observed,
                   verdict=verdict,start=a,end=time.monotonic_ns())
        time.sleep(.25)
    report("end",n=seq,violations=violations,unknown=unknown)
    if violations or unknown:
        raise SystemExit(2)

if __name__=="__main__":
    run()

