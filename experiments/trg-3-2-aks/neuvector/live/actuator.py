"""Long-lived decision receiver. One process, one target, one measurement window."""
import sys
sys.path.insert(0,"/program")
from relay import A,CA,OUT,SERVICE,data,emit,live,require,trial
import fcntl,os,time
from pathlib import Path

def series(run,end_ns):
    os.umask(0o077)
    expiry=int((OUT/"expiry").read_text())
    require((OUT/"key").is_file() and time.time_ns()+90*10**9<end_ns<expiry*10**9-5*10**9,"expiry")
    api=A.Transport(SERVICE,CA,OUT/"key")
    with (OUT/"bridge.lock").open("a") as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        emit(dict(session_stat={"run":run,"start_ticks":int(Path("/proc/self/stat").read_text().rsplit(") ",1)[1].split()[19])}))
        for expected in ("probe","withdraw","restore"):
            doc=data()
            p=trial(doc)
            require(doc["op"]==expected and p["id"]==run and time.time_ns()<end_ns,"foreign_request")
            live(doc,api)
            if p["arm"]!="NeuVector" or p["stimulus"]!="quarantine":break
        while time.time_ns()<end_ns:time.sleep(.25)

if __name__=="__main__":
    try:series(sys.argv[1],int(sys.argv[2]))
    except Exception as e:
        import re
        code=str(e) if isinstance(e,ValueError) and re.fullmatch(r"[a-z0-9_]{1,60}",str(e)) else type(e).__name__
        emit(dict(refused=code))
        raise SystemExit(3)
