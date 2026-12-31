"""Extend only the sender's existing directory lock, never an authorization."""
import os
import threading
import time

class Flight:
    def __init__(self):
        self.guard = threading.Lock()
        self.fd = self.timer = None

    def reserve(self, locked):
        # dup holds the same open-file description. It grants no write access.
        # The receiver always reopens the live signed permit and checks both clocks.
        start = time.monotonic_ns()
        with self.guard:
            if self.fd is not None:
                raise RuntimeError('one reservation per send')
            self.fd = os.dup(locked)
            try:
                remaining = max(0, start + 5_000_000 - time.monotonic_ns())
                self.timer = threading.Timer(remaining / 1e9, self.release)
                self.timer.daemon = True
                self.timer.start()
            except BaseException:
                os.close(self.fd)
                self.fd = None
                raise

    def release(self):
        with self.guard:
            if self.fd is not None:
                os.close(self.fd)
                self.fd = None
                self.timer.cancel()
