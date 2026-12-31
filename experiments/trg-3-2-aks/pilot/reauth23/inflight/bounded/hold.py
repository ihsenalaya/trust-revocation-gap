"""An in-flight hint on the signed inode. Never a source of authority."""
import fcntl
import os

class Flight:
    def __init__(self):
        self.fd = None

    def reserve(self, locked):
        if self.fd is not None:
            raise RuntimeError('one reservation per send')
        # Directory SH still held by issue(). The agent cannot rename this
        # inode here. Use a separate open description, never the OFD marker.
        self.fd = os.open('permit.json',os.O_RDONLY | os.O_NOFOLLOW,dir_fd=locked)
        try:
            fcntl.flock(self.fd,fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BaseException:
            self.release()
            raise

    def release(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
