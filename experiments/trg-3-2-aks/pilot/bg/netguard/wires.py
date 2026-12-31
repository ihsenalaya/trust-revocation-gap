"""Fixed TCP echoes only between the five disposable substitutes. No credentials."""
import json
import os
import socket
import socketserver
import threading
import time


def run():
    c = json.loads(os.environ["SCOPE"])
    who = c["role"]
    if os.path.exists("/var/run/secrets/kubernetes.io/serviceaccount/token") or any(k.startswith("AZURE_") for k in os.environ):
        raise ValueError("unexpected identity")
    def log(event, **fields):
        print(json.dumps(dict(run=c["run"],role=who,event=event,**fields)), flush=True)
    prefix = ("BG32:"+c["run"]+":").encode()
    class Echo(socketserver.StreamRequestHandler):
        def handle(self):
            self.request.settimeout(1)
            line = self.rfile.readline(128)
            if line.startswith(prefix) and line.endswith(b"\n"):
                port = self.server.server_address[1]
                self.request.sendall((who+":"+str(port)+":").encode()+line)
                log("reply",port=port,ticket=line.decode().strip())
    listeners = []
    for port in c["listen"]:
        listener = socketserver.ThreadingTCPServer(("0.0.0.0",port), Echo)
        listener.daemon_threads = True
        threading.Thread(target=listener.serve_forever,daemon=True).start()
        listeners.append(listener)
    log("begin",start=time.monotonic_ns())
    time.sleep(15)
    for i, (name,addr,port,peer,target,expected) in enumerate(c["tests"]*3):
        msg = prefix+(who+":"+str(i)+"\n").encode()
        before = time.monotonic_ns()
        outcome = "error"
        try:
            with socket.create_connection((addr,port),timeout=.75) as sock:
                outcome = "connected"
                sock.sendall(msg)
                if sock.makefile("rb").readline(160) == (peer+":"+str(target)+":").encode()+msg:
                    outcome = "echo"
        except TimeoutError:
            if outcome == "error":
                outcome = "timeout"
        except OSError:
            pass
        log("sample",seq=i,path=name,start=before,end=time.monotonic_ns(),observed=outcome)
    log("end",count=len(c["tests"])*3)
    if listeners:
        time.sleep(420)


if __name__ == "__main__":
    run()
