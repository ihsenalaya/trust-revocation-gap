"""Receive the signed routing hint on the already authenticated bootstrap socket."""
import hashlib
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import transport39

ADD = r'''
import subprocess


def route39(self, conn, plan, stamp):
    try:
        # The published grant still has to be enforced by the kernel on both TCP
        # lanes. Neither this proof nor a TCP echo is an access credential.
        with conn, subprocess.Popen(['/exercise','check39',stamp['public']],
              stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as verify:
            try:
                require(type(stamp['first']) is int and stamp['first']>0)
                data, received = frame(conn,self.stop,bytearray(),4096)
                require(set(data)=={'data','signature'})
                verify.stdin.write(encode(data)+b'\n')
                verify.stdin.flush()
                msg=json.loads(verify.stdout.readline(4096),object_pairs_hook=unique)
                require(msg['at']==plan['at'] and msg['prev']==stamp['first'] and
                        msg['generation']==stamp['first']+2 and msg['sent']<=received and
                        msg['target']==hashlib.sha256(plan['uids']['target'].encode()).hexdigest())
                require(time.clock_gettime_ns(time.CLOCK_BOOTTIME)<msg['until'])
                now=clock()
                self.ready39.set()
                enabled=clock()
                log('hint39',received_ns=received,hint_ns=now,enabled_ns=enabled,
                    packet_sha=hashlib.sha256(encode(data)).hexdigest())
                require(verify.wait(timeout=1)==0)
            finally:
                if verify.poll() is None:
                    verify.kill()
    except Exception as exc:
        log('route_error',reason=type(exc).__name__)
        self.error()


'''


def project(s):
    s=transport39.apply(s)
    for before,after in (
        ('class Probe:',ADD+'class Probe:'),
        ('                key = validate(plan, role, run, ip, net, peer[0])',
         '''                stamp=plan.pop('route39',None)
                require((role=='client')==(stamp is not None))
                key = validate(plan, role, run, ip, net, peer[0])'''),
        ('            return plan, key','            return plan, key, (conn.dup() if stamp else None), stamp'),
        ('        self.slots = threading.BoundedSemaphore(16)',
         '''        self.slots = threading.BoundedSemaphore(16)
        self.ready39=threading.Event()'''),
        ('    def run(self, port, name):','    def run(self, port, name, plan, conn, stamp):'),
        ("        server = threading.Thread(target=self.listen, args=(port,), daemon=True)",
         """        if conn:
            notice=threading.Thread(target=route39,args=(self,conn,plan,stamp),daemon=True)
            self.workers.append(notice)
            notice.start()
        server = threading.Thread(target=self.listen, args=(port,), daemon=True)"""),
        ('            plan, key = accept_plan(', '            plan, key, conn, stamp = accept_plan('),
        ('Probe(plan, key, role).run(port, run)', 'Probe(plan, key, role).run(port, run, plan, conn, stamp)')):
        if s.count(before)!=1:
            raise ValueError(before)
        s=s.replace(before,after)
    compile(s,'probes.py','exec')
    return s


if __name__=='__main__':
    dest=Path(sys.argv[2])
    if dest.exists():
        raise FileExistsError(dest)
    out=project(Path(sys.argv[1]).read_text()).encode()
    dest.write_bytes(out)
    print(hashlib.sha256(out).hexdigest())
