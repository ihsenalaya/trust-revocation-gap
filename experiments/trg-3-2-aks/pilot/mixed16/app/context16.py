"""Reproduce the two changes relative to the immutable idle01 AKS probe."""
from pathlib import Path
import argparse,sys
D=Path(__file__).resolve().parent
sys.path.insert(0,str(D.parents[1]/'recovery'))
import context as parent
def one(s,a,b):
    if s.count(a)!=1:raise ValueError(a)
    return s.replace(a,b)
def files():
    base=parent.files()
    s=base['probe.py'].decode()
    if parent.sha(base['probe.py'])!='676dae3f6f30683ac21f41fcb33f4d72c5ba31718efdb4369590f370c9145a9c':raise ValueError('parent')
    s=one(s,'class Peer:',"from operations import Operations\n\nclass Peer:")
    s=one(s,'        self.errors=0',"""        self.ops=Operations(p,self.j) if role!='witness' else None
        self.errors=0""")
    s=one(s,"                need(set(m)==","""                op=m.pop('op',None)
                need(set(m)==""")
    s=one(s,"\n                c.settimeout(TIMEOUT/NS)","""
                if 'target' in (src,self.role):
                    reply['operation']=self.ops.consume(m,op)
                else:
                    need(op is None,'control')
                c.settimeout(TIMEOUT/NS)""")
    s=one(s,"                stamp=clock()\n                c.sendall(text_bytes(req)", """                packet=req
                if 'target' in (self.role,dst):
                    packet=dict(req,op=self.ops.issue(req,begin))
                stamp=clock()
                c.sendall(text_bytes(packet)""")
    s=one(s,"                    server=reply.pop('server_token')","""                    if 'target' in (self.role,dst):
                        need(reply.pop('operation') in ('duplicate','stale_generation','not_authorized_at_issue','no_current_grant','expired','accepted'),'operation')
                    server=reply.pop('server_token')""")
    row={'probe.py':s.encode(),'operations.py':parent.source(D/'operations.py'),'verify_operation.py':parent.source(D/'verify_operation.py')}
    pins={k:parent.sha(v) for k,v in row.items()}
    row['Dockerfile']=('''ARG REGISTRY
FROM @BASE@
USER 0:0
COPY operations.py probe.py verify_operation.py /opt/trg31/
RUN cd /opt/trg31 && chmod 0444 operations.py probe.py verify_operation.py
USER 10001:10001
RUN cd /opt/trg31 && python3 -I -B -S -c "import hashlib,sys,pathlib; pins=@PINS@; assert all(hashlib.sha256(pathlib.Path(k).read_bytes()).hexdigest()==v for k,v in pins.items());sys.path.insert(0,'.');import probe,verify_operation;verify_operation.run()"
''').replace('@BASE@','$'+'{REGISTRY}/trg/d32-probes@sha256:5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b').replace('@PINS@',repr(pins)).encode()
    return row
if __name__=='__main__':
    dest=Path(sys.argv[1])
    dest.mkdir(mode=0o700,parents=False,exist_ok=False)
    for k,b in files().items():
        (dest/k).write_bytes(b)
        print(k,parent.sha(b))
