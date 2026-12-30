"""Independent HTTP replay for direct88 P2. No access to AKS or Hubble.

The caller supplies the checked source, snapshot and clock joins. A successful
HTTP comparison is never evidence of a particular enforcement mechanism.
"""
from collections import Counter
import gzip
import hashlib
import ipaddress
import json
from pathlib import Path
import statistics
import sys

NS = 1_000_000_000
PERIOD = 250_000_000
TIMEOUT = 180_000_000
MAX_GAP = 500_000_000
N = 5
FLOWS = ("target", "witness", "target_health", "witness_health")
LOSSES = {"TIMEOUT", "REFUSED"}
RC = {"OK": 0, "PROBE_ERROR": 1, "HTTP_ERROR": 2, "IDENTITY_ERROR": 3,
      "REFUSED": 4, "TIMEOUT": 5, "TARGET_UNAVAILABLE": 6}
PLAN = {f"p2-plan-{n:02d}": ("control" if n in (4, 6) else "quarantine",
                              "inter" if n in (1, 3, 5, 6) else "intra")
        for n in range(1, 9)}


def need(value, message):
    if not value:
        raise ValueError(message)


def pair(p):
    need(type(p) in (tuple, list) and len(p) == 2 and
         all(type(i) is int for i in p) and p[0] <= p[1], "BAD_TIME_BOUNDS")
    return p


def elapsed(end, origin):
    return [end[0] - origin[1], end[1] - origin[0]]


def continuous(a, b):
    return (b["seq"] == a["seq"] + 1 and
            0 < b["start_mono_ns"] - a["start_mono_ns"] <= MAX_GAP and
            a["end_mono_ns"] <= b["start_mono_ns"])


def five(samples, allowed):
    run = []
    for r in samples:
        if run and not continuous(run[-1], r):
            run = []
        if r["status"] in allowed:
            run.append(r)
            if len(run) == N:
                return run
        else:
            run = []
    return []


def streams(rows, placement):
    groups = {f: [] for f in FLOWS}
    events, attempts = set(), set()
    observers, destinations, boots = {}, {}, {}
    for r in rows:
        flow, state = r["flow"], r["status"]
        need(flow in groups and r["schema"] == "p2/1" and r["timeout_ns"] == TIMEOUT
             and r["dest_port"] == 8080, "PROBE_CONTRACT")
        need(state in RC and type(r["rc"]) is int and RC[state] == r["rc"]
             and (r["error"] is None) == (state == "OK"), "PROBE_STATE")
        if state == "OK":
            need(r["http"] == 200 and r["response_uid"] == r["dest_uid"], "RESPONSE_UID")
        if state in LOSSES:
            need(r["http"] is None or (state == "TIMEOUT" and r.get("step") == "body"),
                 "LOSS_WITH_RESPONSE")
        need(type(r["seq"]) is int and r["seq"] >= 0 and
             (state == "PROBE_ERROR" or type(r["source_port"]) is int and
              0 < r["source_port"] <= 65535), "PROBE_ORIGIN")
        required = ("campaign", "attempt", "node", "observer_uid", "dest_uid",
                    "source_ip", "dest_ip", "clock_id", "event_id")
        need(all(type(r[k]) is str and r[k] for k in required), "MISSING_ID")
        attempts.add((r["campaign"], r["attempt"]))
        need(r["event_id"] not in events, "DUPLICATE_EVENT")
        events.add(r["event_id"])
        role = flow.split("_")[0]
        health = flow.endswith("_health")
        source = role if health else "client"
        if health:
            need(r["source_ip"] == r["dest_ip"] == "127.0.0.1" and
                 r["observer_uid"] == r["dest_uid"], "LOCAL_IDENTITY")
        else:
            for ip in (r["source_ip"], r["dest_ip"]):
                addr = ipaddress.IPv4Address(ip)
                need(not (addr.is_loopback or addr.is_unspecified or addr.is_multicast or
                          addr.is_link_local or addr.is_reserved), "DIRECT_POD_IP")
            peer = (r["dest_uid"], r["dest_ip"])
            need(destinations.setdefault(role, peer) == peer, "ENDPOINT_CHANGED")
        key = (r["observer_uid"], r["node"], r["source_ip"])
        need(observers.setdefault(source, key) == key and
             boots.setdefault(r["node"], r["clock_id"]) == r["clock_id"], "OBSERVER_CHANGED")
        m0, m1 = pair([r["start_mono_ns"], r["end_mono_ns"]])
        u0, u1 = pair([r["start_utc_ns"], r["end_utc_ns"]])
        a, b = pair(r["start"]), pair(r["end"])
        need(a[0] <= b[0] and a[1] <= b[1] and
             b[0] - a[1] <= m1 - m0 <= b[1] - a[0], "OFFSET_MISMATCH")
        need(abs((m1 - m0) - (u1 - u0)) <= 5_000_000, "CLOCK_STEP")
        groups[flow].append(r)
    need(len(attempts) == 1 and all(groups.values()), "MIXED_OR_MISSING_STREAM")
    need(len({x[0] for x in observers.values()}) == 3 and
         len({x[1] for x in destinations.values()} | {observers["client"][2]}) == 3,
         "IDENTITY_COLLISION")
    for role, peer in destinations.items():
        need(peer[0] == observers[role][0], "SERVER_CHANGED")
    need(observers["witness"][1] == observers["target"][1] and
         (observers["client"][1] == observers["target"][1]) == (placement == "intra"),
         "PLACEMENT")
    for flow, group in groups.items():
        group.sort(key=lambda r: r["seq"])
        need(len({r["seq"] for r in group}) == len(group), "DUPLICATE_SEQUENCE")
        # A measured dispatch may be late. Its recorded due time, when present,
        # must still progress on the 250 ms grid, including skipped epochs.
        if any("scheduling_lag_ns" in r for r in group):
            need(all(type(r.get("scheduling_lag_ns")) is int for r in group) and
                 len({r["start_mono_ns"] - r["scheduling_lag_ns"] - r["seq"] * PERIOD
                      for r in group}) == 1, "CADENCE_GRID")
        need(all(x["end_mono_ns"] <= y["start_mono_ns"] and x["start"][0] < y["start"][0]
                 for x, y in zip(group, group[1:])), "NONCHRONOLOGICAL")
    return groups


def reduce_http(d):
    unit, arm = d["unit"], d["arm"]
    need(unit in PLAN and PLAN[unit][0] == arm, "PLAN")
    placement = PLAN[unit][1]
    for key in ("signed_ok", "identity_ok", "clock_ok"):
        need(d[key] is True, key.upper())
    t0 = pair(d["t0"])
    stop = t0[0] + 60 * NS
    need(t0[1] < stop, "UNCERTAIN_WINDOW")
    policy, removal = d["policy"], d["removal"]
    if policy is not None:
        pair(policy)
    if removal is not None:
        pair(removal)
        need(removal[0] >= t0[1] + 60 * NS and policy is not None and
             removal[0] >= policy[1], "PREMATURE_WITHDRAWAL")
    groups = streams(d["rows"], placement)
    counts, post, restored, cadence = {}, {}, {}, {}
    for flow, group in groups.items():
        before = [r for r in group if r["end"][1] < t0[0]][-N:]
        need(five(before, {"OK"}) and t0[1] - before[-1]["end"][0] <= MAX_GAP,
             "INVALID_BASELINE")
        rows = [r for r in group if t0[1] < r["start"][0] and r["end"][1] <= stop]
        post[flow] = rows
        need(rows and rows[0]["start"][1] - t0[0] <= MAX_GAP and
             stop - rows[-1]["end"][0] <= MAX_GAP and
             all(continuous(a, b) for a, b in zip(rows, rows[1:])), "INCOMPLETE_OBSERVATION")
        need(all(r["status"] not in ("PROBE_ERROR", "IDENTITY_ERROR") for r in rows),
             "PROBE_FAILURE")
        gaps = [b["start_mono_ns"] - a["start_mono_ns"] for a, b in zip(rows, rows[1:])]
        cadence[flow] = {"median_ns": statistics.median(gaps), "max_ns": max(gaps)}
        c = Counter(r["status"] for r in rows)
        counts[flow] = {k: c[k] for k in RC}
        if removal is not None:
            recovery = [r for r in group if removal[1] < r["start"][0] and
                        r["end"][1] <= removal[0] + 15 * NS]
            run = five(recovery, {"OK"})
            if not run:
                need(recovery and recovery[0]["start"][1] - removal[0] <= MAX_GAP and
                     removal[0] + 15 * NS - recovery[-1]["end"][0] <= MAX_GAP and
                     all(continuous(a, b) for a, b in zip(recovery, recovery[1:])) and
                     all(r["status"] not in ("PROBE_ERROR", "IDENTITY_ERROR") for r in recovery),
                     "INCOMPLETE_RECOVERY")
            restored[flow] = elapsed(run[-1]["end"], removal) if run else None

    target = post["target"]
    def last_ok(rows):
        last = next((r for r in reversed(rows) if r["status"] == "OK"), None)
        return elapsed(last["end"], t0) if last else None

    loss = next((r for r in target if r["status"] in LOSSES), None)
    run = five(target, LOSSES)
    healthy = all(all(r["status"] == "OK" for r in post[f]) for f in FLOWS[1:])
    restored_ok = all(restored.values()) if removal is not None else None
    status, reason = "failed", "CONTROL_DISRUPTED"
    if not healthy:
        if any(r["status"] != "OK" for r in post["target_health"]):
            reason = "TARGET_UNAVAILABLE"
    elif arm == "control":
        if policy is None and all(r["status"] == "OK" for r in target):
            status, reason = "ok", "CONTROL_OK"
    elif policy is None:
        reason = "MISSING_POLICY"
    elif policy[1] < t0[0]:
        reason = "PREEXISTING_POLICY"
    elif removal is None:
        reason = "MISSING_WITHDRAWAL"
    elif not restored_ok:
        reason = "RESTORATION_FAILED"
    elif not run:
        status, reason = "censored", "NO_STABLE_LOSS_BY_HORIZON"
    else:
        status, reason = "ok", "REACHABILITY_LOSS"
    after_policy = [r for r in target if r["start"][0] > policy[1]] if policy is not None else []
    return dict(unit=unit, arm=arm, placement=placement, status=status, reason=reason,
                scope="HTTP_ONLY", attribution="INCONCLUSIVE", causal="indeterminate",
                counts=counts, cadence=cadence, target_timeout=counts["target"]["TIMEOUT"],
                target_refused=counts["target"]["REFUSED"], controls_ok=healthy,
                last_ok_ns=last_ok(target),
                first_loss_ns=elapsed(loss["end"], t0) if loss else None,
                stable_start_ns=elapsed(run[0]["end"], t0) if run else None,
                stable_confirm_ns=elapsed(run[-1]["end"], t0) if run else None,
                returns_after_confirmation=sum(r["status"] == "OK" and r["seq"] > run[-1]["seq"]
                                               for r in target) if run else None,
                policy_ns=elapsed(policy, t0) if policy is not None else None,
                after_policy_n=len(after_policy) if policy is not None else None,
                after_policy_ok=sum(r["status"] == "OK" for r in after_policy) if policy is not None else None,
                first_loss_from_policy_ns=elapsed(loss["end"], policy) if policy is not None and loss else None,
                restored=restored_ok, recovery_ns=restored or None,
                **{f + "_ok": counts[f]["OK"] for f in FLOWS},
                **{f + "_n": len(post[f]) for f in FLOWS})


def evaluate(data):
    try:
        return reduce_http(data)
    except (ValueError, KeyError, TypeError, IndexError, OverflowError) as error:
        # Keep malformed observations private. Never echo external values here.
        unit = data.get("unit") if isinstance(data, dict) else None
        text = str(error) if type(error) is ValueError else ""
        return dict(unit=unit if type(unit) is str and unit in PLAN else None,
                    status="invalid", reason=text if text.isidentifier() and text.isupper()
                    else "INCOMPLETE_EVIDENCE", scope="HTTP_ONLY", attribution="INCONCLUSIVE",
                    causal="indeterminate")


def unique(items):
    result = dict(items)
    need(len(items) == len(result), "DUPLICATE_FIELD")
    return result


if __name__ == "__main__":
    raw = Path(sys.argv[1]).read_bytes()
    need(hashlib.sha256(raw).hexdigest() == sys.argv[2], "SHA")
    if raw.startswith(b"\x1f\x8b"):
        raw = gzip.decompress(raw)
    result = evaluate(json.loads(raw, object_pairs_hook=unique))
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    sys.exit(2 if result["status"] == "invalid" else 0)
