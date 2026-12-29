"""TRG 3.0 P2 · allocation, bounded observation cost, and historical timing projection.
No discovery, credentials, controller or cluster commands. All transports are injected.
"""
import argparse
import csv
from hashlib import sha256
import itertools
import json
from pathlib import Path
import resource
import statistics
import time

SEED=20261229
N=10**9
GAPS_MS=(7000,2000,500)
READS=("target_cep","client_cep","client_pod","target_pod","namespace_policy_list",
       "agent_policy_get","agent_endpoint_get","hubble_http")
TRAFFIC={"http_new":8080,"tcp_session":18081,"continuous":18082,"udp":18083}
COUNTERS=("apiserver_requests","agent_rx_bytes","agent_tx_bytes","agent_cpu_ns","operator_cpu_ns")
GAUGES=("agent_rss_bytes","operator_rss_bytes")


def need(test):
    if not test:
        raise ValueError("unverified observation")


def plan():
    rows=[]
    for block in range(1,11):
        cells=itertools.product(("quarantine","control"),("intra","inter"),("A","B"),GAPS_MS)
        order=lambda x:sha256(":".join(map(str,(SEED,"P2",block,*x))).encode()).digest()
        for arm,placement,target,gap in sorted(cells,key=order):
            client=target if placement=="intra" else ("B" if target=="A" else "A")
            rows.append(dict(version="3.0",trial=len(rows)+1,block=block,arm=arm,placement=placement,
                             target=target,witness=target,client=client,observer=target,gap_ms=gap,
                             http=TRAFFIC["http_new"],tcp_session=TRAFFIC["tcp_session"],
                             continuous=TRAFFIC["continuous"],udp=TRAFFIC["udp"]))
    return rows


def placement(slot,pinned,observed,pods,agent):
    """Alias -> (Node UID, runtime ID), then resolve the single local agent by node."""
    need(slot==plan()[slot["trial"]-1] and set(pinned)=={"A","B"} and pinned==observed)
    need(all(len(x)==2 and all(isinstance(s,str) and s for s in x) for x in pinned.values()))
    need(all(a!=b for a,b in zip(pinned["A"],pinned["B"])))
    need(set(pods)=={"target","client","witness"} and len({p["uid"] for p in pods.values()})==3)
    for role,info in pods.items():
        need(info["ready"] is True and info["uid"] and info["node_uid"]==pinned[slot[role]][0])
    need(agent["ready"] is True and agent["uid"] and agent["image_verified"] is True
         and agent["node_uid"]==pinned[slot["observer"]][0])
    return dict(target_node_uid=pods["target"]["node_uid"],client_node_uid=pods["client"]["node_uid"],
                agent_uid=agent["uid"])


def stamp():
    return dict(utc_ns=time.time_ns(),mono_ns=time.monotonic_ns(),cpu_ns=time.thread_time_ns(),
                process_peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


def cycle(read,store):
    """read(key) -> original bytes. store(key, bytes) -> durable private storage.
    Neither raw payload nor exception messages appear in this compact timing record.
    """
    rows=[]
    for key in READS:
        record=dict(key=key,start=stamp(),length=None,sha256=None,error=None)
        try:
            body=read(key)
            need(type(body) is bytes)
            record["response"]=stamp()
            store(key,body)
            record.update(length=len(body),sha256=sha256(body).hexdigest())
        except Exception as exc:
            record["error"]=type(exc).__name__
        record["end"]=stamp()
        rows.append(record)
    valid=all(not r["error"] and r["length"] is not None for r in rows)
    first,last=rows[0]["start"],rows[-1]["end"]
    return dict(reads=rows,complete=valid,started=first,ended=last,
                endpoint_end=rows[-2]["end"],cpu_thread_ns=last["cpu_ns"]-first["cpu_ns"],
                manager_peak_kib=last["process_peak_kib"],requested_get=len(READS)-3,
                requested_exec=3,returned_body_bytes=sum(r["length"] or 0 for r in rows) if valid else None)


def observe(slot,read,store,emit,stop):
    """Sequential, post-completion wait. Every error occupies its position in the sequence."""
    need(slot==plan()[slot["trial"]-1])
    seq=0
    while True:
        result=cycle(read,lambda key,data:store(seq,key,data))
        emit(dict(seq=seq,trial=slot["trial"],gap_ms=slot["gap_ms"],**result))
        seq+=1
        if stop.is_set():
            return
        stop.wait(slot["gap_ms"]/1000)


def external_cost(points):
    """A missing counter is not zero. Require a consistent process lineage and monotonic deltas."""
    need(len(points)>=2)
    first,last=points[0],points[-1]
    need(all(x["lineage"]==first["lineage"] and x["lineage"] and x["scope_verified"] is True
             and all(type(x.get(k)) is int and x[k]>=0 for k in (*COUNTERS,*GAUGES,"mono_ns"))
             for x in points))
    need(all(0<b["mono_ns"]-a["mono_ns"]<=2*N and
             all(b[k]>=a[k] for k in COUNTERS) for a,b in zip(points,points[1:])))
    return dict(elapsed_ns=last["mono_ns"]-first["mono_ns"],
                **{k:last[k]-first[k] for k in COUNTERS},
                **{"peak_"+k:max(p[k] for p in points) for k in GAUGES})


def state(raw):
    """Additional fields for the finer study. Does not authorize a denial."""
    s=raw["status"]
    p=s["policy"]
    spec,real=p["spec"],p["realized"]
    desired=spec.get("policy-revision")
    realized=real.get("policy-revision")
    for v in (desired,realized):
        need(v is None or type(v) is int and v>0)
    status=s["state"]
    need(status in ("waiting-for-identity","waiting-to-regenerate","regenerating","ready",
                    "creating","not-ready","disconnecting","disconnected","restoring"))
    return dict(state=status,desired_revision=desired,realized_revision=realized,
                same_policy=spec==real,both=real.get("policy-enabled")=="both",
                same_security_identity=s["identity"].get("id")==real.get("id")
                if s["identity"].get("id") and real.get("id") else None)


def projection(history):
    """Sensitivity only. Re-use the duration of a complete observed cycle.
    Nominal request counts omit auxiliary API calls made inside exec.
    """
    table=[]
    rows={}
    with (history/"samples.csv").open() as f:
        for r in csv.DictReader(f):
            rows.setdefault(r["id"],[]).append(int(r["width_ns"])+int(r["hubble_ns"]))
    need(len(rows)==40)
    for trial,widths in rows.items():
        for gap in GAPS_MS:
            median=statistics.median(widths)
            # Formula over a standardized 60 s horizon; fractional expectation.
            period=median+gap*1_000_000
            cycles=60*N/period
            table.append(dict(id=trial,gap_ms=gap,median_work_s=median/N,period_s=period/N,
                              nominal_cycles=cycles,nominal_get=5*cycles,nominal_exec=3*cycles,
                              nominal_busy_fraction=median/period))
    return table


def write(path,rows):
    with path.open("x") as f:
        w=csv.DictWriter(f,fieldnames=rows[0].keys(),lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("history",type=Path)
    p.add_argument("new_output",type=Path)
    args=p.parse_args()
    args.new_output.mkdir(mode=0o700,exist_ok=False)
    write(args.new_output/"matrix.csv",plan())
    write(args.new_output/"sensitivity.csv",projection(args.history))


def evidence_times(pairs, probe_ends, sample_ends, packet_reads, watch_join, archive_verified,
                   final_verified, verdict_start, verdict_end):
    """Time evidence *after* attribution by the frozen verifier. No creation of a verdict.
    Inputs are UTC ns timestamps from distinct checkpoints, not synthesized latencies.
    """
    need(len(pairs)==5 and len({p["probe"] for p in pairs})==len({p["event"] for p in pairs})==5)
    required=[]
    for p in pairs:
        i,j=p["sample_indices"]
        a,b=p["brackets_ns"]
        when=p["time_ns"]
        need(j==i+1 and a[1]+5_000_000<=when<=b[0]-5_000_000 and b[1]-a[0]<=20*N)
        need(sample_ends[i]>=a[1] and sample_ends[j]>=b[1] and
             probe_ends[p["probe"]]>=when and packet_reads[p["event"]]>=when)
        required.extend((sample_ends[i],sample_ends[j],probe_ends[p["probe"]],packet_reads[p["event"]]))
    ready=max(required)
    need(max(ready,watch_join,archive_verified)<=final_verified<=verdict_start<=verdict_end)
    return dict(last_pair_input_ns=ready,proof_complete_ns=final_verified,
                native_verdict_ns=[verdict_start,verdict_end])
