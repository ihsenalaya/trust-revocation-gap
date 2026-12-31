"""Linux-only tests of the sender reservation, never counted in AKS results."""
import fcntl, os, sys, tempfile, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from hold import Flight

def trial(wait):
    with tempfile.TemporaryDirectory() as root:
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
        other=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
        try:
            fcntl.flock(fd,fcntl.LOCK_SH)
            r=Flight()
            r.reserve(fd)
            os.close(fd)
            try:
                fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                raise RuntimeError('lost reservation')
            if wait:
                time.sleep(.025)
            else:
                r.release()
            fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            r.release()
            r.release()
        finally:
            os.close(other)
if __name__=='__main__':
    trial(False)
    trial(True)
    print('shared lock, acknowledgement, timer, idempotent release OK')
