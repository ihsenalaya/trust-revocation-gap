"""P5 timing and counter checks for the instrumented, dedicated kind controller.

All cross-process monotonic times use Linux CLOCK_MONOTONIC on the same host.
This module is pure, with no cluster client and no ability to change TRG policy.
"""
from collections import defaultdict
import re

NS = 10**9
RID = re.compile(r"[A-Za-z0-9._:-]{1,128}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def request_id(headers):
    """Retain just the experiment ID. Never log any other request header."""
    ids = headers.get_all("X-TRG-Request-ID", [])
    if len(ids) != 1 or not RID.fullmatch(ids[0]):
        return None
    return ids[0]


def bounds(row):
    a,b = (row[pos]["mono_ns"] for pos in ("start","end"))
    require(type(a) is int and type(b) is int and 0 <= a <= b, "clock reversed")
    return a,b


def _counter(row):
    n=row["result"]["calls"]
    require(type(n) is int and n >= 0 and row["status"]=="OK" and
            row["returncode"]==0 and row["code"]==200, "counter observation unavailable")
    return n


def account(begin, end, operations, access, refs, strategy, duration_s):
    """Attribute source GETs and real counter increments to two pre-specified windows.

    A sample's exact extraction time is not inferred from HTTP arrival. The possible
    cumulative count is bracketed using each increment's before/after timestamps.
    Failures of instrumentation invalidate the arm. A real count discrepancy
    stays in the output, including when it arises only at a measurement boundary.
    """
    t0,t1=bounds(begin)
    t2,t3=bounds(end)
    stop=t1+duration_s*NS
    require(type(duration_s) is int and 0 < duration_s and t1 < stop <= t2,
            "overlapping or incomplete window")
    uid=begin["result"].get("operator_identity")
    require(bool(uid) and uid==end["result"].get("operator_identity"),"operator replacement")
    before,after=_counter(begin),_counter(end)
    require(before<=after,"counter reset")
    opmap={}
    for op in operations:
        start,inc,done,finish=(op[k] for k in ("start_mono_ns","increment_mono_ns",
                    "increment_done_mono_ns","end_mono_ns"))
        require(all(type(t) is int and t>0 for t in (start,inc,done,finish)) and
                start<=inc<=done<=finish,"operation clock unavailable or reversed")
        if start>t3:
            continue
        key=op["request_id"]
        require(type(key) is str and RID.fullmatch(key) and key not in opmap,
                "missing or duplicate collector ID")
        require(bool(op["reconcile_id"]) and op["artifact_ref"] in refs and
                op["strategy"]==strategy and op["source_type"]=="ControlledEvidence" and
                type(op["failed"]) is bool, "foreign or incomplete collector operation")
        require(all(type(op[k]) is int and op[k]>0 for k in ("start_ns","increment_ns","end_ns")),
                "UTC diagnostics missing")
        opmap[key]=op
    require(opmap, "collector log unavailable")
    requests=defaultdict(list)
    ids=set()
    for r in access:
        if r["route"]!="get":
            continue
        a,b=bounds(r)
        key=r.get("request_id")
        if a>t3 and key not in opmap:
            continue
        require(r["method"]=="GET" and r["subject"] in refs and key in opmap and
                r.get("event_id") and r["event_id"] not in ids, "missing or duplicate source identity")
        ids.add(r["event_id"])
        op=opmap[key]
        require(op["increment_done_mono_ns"]<=a<=op["end_mono_ns"] and
                op["artifact_ref"]==r["subject"], "unmatched GET identity or monotonic domain")
        requests[key].append(r)
    for k,op in opmap.items():
        require(op["failed"] or requests[k], "successful operation without source GET")
    ops=sorted(opmap.values(),key=lambda x:x["increment_mono_ns"])
    gets=[r for group in requests.values() for r in group]
    def snapshot(start,finish,count):
        minimum=sum(o["increment_done_mono_ns"]<start for o in ops)
        maximum=sum(o["increment_mono_ns"]<=finish for o in ops)
        require(minimum<=count<=maximum,"counter incompatible with operation history")
        return dict(start_mono_ns=start,end_mono_ns=finish,measured=count,
                    possible=[minimum,maximum],
                    overlapping_increments=[o["request_id"] for o in ops
                         if o["increment_done_mono_ns"]>=start and o["increment_mono_ns"]<=finish])
    sample_start=snapshot(t0,t1,before)
    sample_end=snapshot(t2,t3,after)
    def window(limit):
        arrivals=[r for r in gets if t1<=bounds(r)[0]<limit]
        completed=[r for r in gets if t1<=bounds(r)[1]<limit]
        certain=[o for o in ops if o["increment_mono_ns"]>=t1 and o["increment_done_mono_ns"]<limit]
        possible=[o for o in ops if o["increment_done_mono_ns"]>=t1 and o["increment_mono_ns"]<limit]
        keys={r["request_id"] for r in arrivals}
        certain_ids={o["request_id"] for o in certain}
        possible_ids={o["request_id"] for o in possible}
        return dict(start_mono_ns=t1,end_mono_ns=limit,duration_ns=limit-t1,gets=len(arrivals),
                get_completions=len(completed),distinct_request_ids=len(keys),
                additional_gets_same_id=len(arrivals)-len(keys),
                source_errors=sum(r["status"]!="OK" or r["http_code"]!=200 for r in arrivals),
                collector_failures=sum(o["failed"] for o in certain),
                increment_count_bounds=[len(certain),len(possible)],
                increment_without_arrival=sorted(certain_ids-keys),
                arrival_without_increment=sorted(keys-possible_ids),
                uncertain_increments=sorted(possible_ids-certain_ids),
                counter_delta_minus_gets=after-before-len(arrivals),
                get_cpm=60*NS*len(arrivals)/(limit-t1))
    cuts={"begin_start":t0,"begin_end":t1,"nominal_end":stop,"end_start":t2,"end_end":t3}
    in_flight={name:dict(collector=[o["request_id"] for o in ops
                                if o["start_mono_ns"]<=t<o["end_mono_ns"]],
                         source=sorted(r["event_id"] for r in gets if bounds(r)[0]<=t<bounds(r)[1]))
               for name,t in cuts.items()}
    return dict(initial=sample_start,final=sample_end,counter_delta=after-before,
                nominal=window(stop),between=window(t2),in_flight=in_flight,
                tail_get_ids=sorted(r["request_id"] for r in gets if stop<=bounds(r)[0]<t2),
                matched_operations=len(ops),operator_lifetime_verified=True,
                clock="linux-CLOCK_MONOTONIC", endpoints="[start,end)")

