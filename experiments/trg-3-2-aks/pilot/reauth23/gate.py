"""Project the same LiveGen traffic with a read-only publication fence."""
from textwrap import indent

HELPERS = '''
import fcntl, struct
from contextlib import contextmanager

@contextmanager
def read23(directory='/app-auth'):
    fd=None
    ok=False
    try:
        try:
            fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            deadline=time.monotonic_ns()+25_000_000
            while time.monotonic_ns()<deadline:
                try:
                    fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
                    ok=True
                    break
                except BlockingIOError:
                    time.sleep(.00025)
        except OSError:
            ok=False
        yield fd if ok else None
    finally:
        if fd is not None:
            os.close(fd)

def live23(directory):
    # Linux amd64. OFD write lock can only be installed via a writable
    # descriptor. Reader mounts are read-only and the permit is mode 0444.
    if directory is None:raise ValueError('publication_busy')
    fd=os.open('permit.json',os.O_RDONLY|os.O_NOFOLLOW,dir_fd=directory)
    try:
        raw=os.read(fd,65536)
        query=struct.pack('hhqqi4x',fcntl.F_RDLCK,os.SEEK_SET,0,0,0)
        answer=fcntl.fcntl(fd,fcntl.F_OFD_GETLK,query)
        kind,whence,start,length,pid=struct.unpack('hhqqi4x',answer)
        need((kind,whence,start,length,pid)==(fcntl.F_WRLCK,os.SEEK_SET,0,0,-1),'agent_dead')
        return raw
    finally:
        os.close(fd)
'''

def apply(name,s):
    def edit(a,b):
        nonlocal s
        if s.count(a)!=1:raise ValueError('probe source drift: '+a[:30])
        s=s.replace(a,b)
    if name=='probe.py':
        edit('from operations import Operations','from operations import Operations, read23')
        edit('with peer.ops.lock:\n            grant,allow,_,_=peer.ops.permit()',
             'with peer.ops.lock,read23() as locked:\n            grant,allow,_,_=peer.ops.permit(locked)')
        return s
    if name!='operations.py':raise ValueError('scope')
    edit('class Operations:',HELPERS+'\nclass Operations:')
    edit('    def permit(self):','    def permit(self,locked):')
    edit("raw=Path('/app-auth/permit.json').read_bytes()",'raw=live23(locked)')
    # Account for the wait. Keep result logging and network I/O outside the lock.
    for event in ('app_issue','app_result'):
        start=s.index('            seq,v,d,e=self.permit()')
        end=s.index("            self.log.write('"+event+"'",start)
        text=s[start:end]
        edit(text,'            with read23() as locked:\n'+indent(text.replace('self.permit()','self.permit(locked)'),'    '))
    return s
