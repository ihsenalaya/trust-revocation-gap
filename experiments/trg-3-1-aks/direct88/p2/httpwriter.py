"""Retry-only P2 client writer. One durable original Trial.log per sample."""
import queue
import threading
import time


class HTTPWriteFault(RuntimeError):
    pass


class HTTPWriter:
    def __init__(self, sink, capacity=16, timeout=2.0):
        if not (1 <= capacity <= 16 and 0 < timeout <= 2.0):
            raise ValueError("http-bounds")
        self.sink, self.timeout = sink, timeout
        self.jobs = queue.Queue(maxsize=capacity)
        self.sent = self.stored = 0
        self.problem = None
        self.done = False
        self.worker = threading.Thread(target=self._drain, daemon=True)

    def __enter__(self):
        self.worker.start()
        return self

    def _drain(self):
        try:
            while True:
                row = self.jobs.get()
                try:
                    if row is None:
                        return
                    self.sink("http", row)
                    self.stored += 1
                finally:
                    self.jobs.task_done()
        except BaseException as e:
            self.problem = e

    def check(self):
        if self.problem is not None:
            raise HTTPWriteFault("http-fsync") from self.problem

    def submit(self, row):
        self.check()
        if self.done or not self.worker.is_alive():
            raise HTTPWriteFault("http-closed")
        try:
            self.jobs.put_nowait(row.copy())
        except queue.Full:
            raise HTTPWriteFault("http-overflow") from None
        self.sent += 1

    def __exit__(self, *exc):
        self.done = True
        limit = time.monotonic() + self.timeout
        if self.worker.is_alive():
            try:
                self.jobs.put(None, timeout=self.timeout)
            except queue.Full:
                self.check()
                raise HTTPWriteFault("http-drain") from None
        self.worker.join(max(0, limit-time.monotonic()))
        self.check()
        if self.worker.is_alive() or self.jobs.unfinished_tasks or self.stored != self.sent:
            raise HTTPWriteFault("http-not-flushed")


def http_next(i, now_ns, start_ns, period_ns):
    if now_ns > start_ns+(i+1)*period_ns:
        raise HTTPWriteFault("http-missed-slot")
    return i+1
