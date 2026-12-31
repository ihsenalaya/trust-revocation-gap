"""Linux-only checks of permit publication, independent processes, no AKS."""
import fcntl, os, signal, struct, tempfile, time, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from gate import HELPERS

def require(ok,why):
    if not ok: raise ValueError(why)
guard={'need':require,'os':os,'time':time}
exec(HELPERS,guard)
read,live=guard['read23'],guard['live23']

def blocked(d):
    try:
        with read(d) as fd:live(fd)
    except ValueError:return True
    return False

def writer(folder,cmd,ack):
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY)
    now=None
    while True:
        action=os.read(cmd,1)
        if action==b'F':
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if now:now.close()
        elif action in (b'1',b'2'):
            path=Path(folder)/'pending'
            now=path.open('xb')
            now.write(action)
            now.flush()
            os.fsync(now.fileno())
            os.fchmod(now.fileno(),0o444)
            os.replace(path,Path(folder)/'permit.json')
            os.fsync(fd)
            fcntl.fcntl(now.fileno(),fcntl.F_OFD_SETLK,struct.pack('hhqqi4x',fcntl.F_WRLCK,os.SEEK_SET,0,0,0))
            fcntl.flock(fd,fcntl.LOCK_UN)
        elif action==b'S':
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:pass
            else:raise ValueError('reader did not exclude writer')
        else:return
        os.write(ack,b'R')

def scenario(stop_before_publish):
    with tempfile.TemporaryDirectory() as path:
        rr,rw=os.pipe()
        ar,aw=os.pipe()
        pid=os.fork()
        if pid==0:
            try:writer(path,rr,aw)
            finally:os._exit(1)
        def command(key):
            os.write(rw,key)
            require(os.read(ar,1)==b'R','writer')
        os.close(rr)
        os.close(aw)
        try:
            command(b'F')
            command(b'1')
            with read(path) as fd:
                require(live(fd)==b'1','first')
                command(b'S')
            command(b'F')
            require(blocked(path),'reader while publishing')
            if not stop_before_publish:
                command(b'2')
                with read(path) as fd:require(live(fd)==b'2','second')
        finally:
            os.kill(pid,signal.SIGKILL)
            os.waitpid(pid,0)
            os.close(ar)
            os.close(rw)
        require(blocked(path),'agent unavailable')

if __name__=='__main__':
    scenario(True)
    scenario(False)
    print('shared lock, transition, dead agent before and after publication OK')
