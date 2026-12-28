"""Run a bounded loopback instrumentation check. Emit JSONL on stdout only."""
from pathlib import Path
import sys
import threading
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import p2


def main():
    host="127.0.0.1"
    ctx=dict(source_ip=host,node="local-loopback",observer_uid="local-client",
             campaign="synthetic-p2",attempt="p2-loopback")
    # Two flow labels on the same endpoint exercise scheduling and connection handling.
    # This deliberately supplies no independent controls and never invokes analyze().
    with p2.make_server(host,0,"loopback") as server:
        worker=threading.Thread(target=server.serve_forever,daemon=True)
        worker.start()
        records=[]
        def emit(row):
            records.append(row)
            p2._emit(row)
        try:
            p2.streams(ctx,[("target",host,"loopback"),("witness",host,"loopback")],
                       1.25,emit=emit,port=server.server_port)
        finally:
            server.shutdown()
            worker.join(2)
        p2.require(len(records)==10 and all(r["status"]=="OK" for r in records)
                   and len({r["source_port"] for r in records})==10,
                   "incomplete synthetic connection check")


if __name__=="__main__":
    main()
