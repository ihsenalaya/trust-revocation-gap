"""Sampling callbacks for a dedicated Linux bridge process. Never inspect a peer's /proc."""
import hashlib
from pathlib import Path
import time

S=10**9


def current(proc=Path("/proc")):
    with (proc/"self"/"stat").open("rb") as f:
        line=f.read(4096)
    pid=int(line.split(b" ",1)[0])
    ticks=int(line.rsplit(b")",1)[1].split()[19])
    boot=(proc/"sys"/"kernel"/"random"/"boot_id").read_text().strip()
    with (proc/"self"/"status").open("rb") as f:
        rss,=[x.split()[1:] for x in f if x.startswith(b"VmRSS:")]
    if not (pid>0 and ticks>0 and boot and len(rss)==2 and rss[1]==b"kB" and int(rss[0])>0):
        raise ValueError("adapter_identity")
    ident=hashlib.sha256(f"{boot}:{pid}:{ticks}".encode("ascii")).hexdigest()
    return dict(process_sha256=ident,kind="adapter",cpu_ns=time.process_time_ns(),rss_bytes=int(rss[0])*1024)


def sample(start_ns,read,emit):
    """Run in an independent thread. read() collects contemporaneous engine
    counters from an already authorized observer. emit() persists one sample.
    Never backfill missed ticks, normalize a reset, or use stale cached metrics."""
    lo=time.monotonic_ns()
    wall=time.time_ns()
    hi=time.monotonic_ns()
    if hi-lo>5_000_000 or wall>=start_ns:
        raise ValueError("start")
    first=(lo+hi)//2+start_ns-wall
    for i in range(81):
        step=first+i*S
        time.sleep(max(0,(step-time.monotonic_ns())/S))
        start=time.monotonic_ns()
        stamp=time.time_ns()
        entries=read()
        stop=time.monotonic_ns()
        if (abs(stamp-start_ns-i*S)>100_000_000 or start<step or stop-step>100_000_000
                or not entries or len(entries)!=len({p["process_sha256"] for p in entries})):
            raise ValueError("stale_or_missing")
        emit(dict(seq=i,utc_ns=stamp,processes=entries))
