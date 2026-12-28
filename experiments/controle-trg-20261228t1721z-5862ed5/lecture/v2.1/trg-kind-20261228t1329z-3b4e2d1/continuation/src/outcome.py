"""Terminal outcomes shared by the live ledger and independent replay.

A terminal outcome is not a qualification decision. A technical exception must
leave an invalid entry, never a successful default. The native evidence and its
full replay remain authoritative. Do not edit the producer's result in place.
"""
import math
from . import p5

TERMINAL = frozenset(("ok", "failed", "censored"))
NS = 10**9
FLOWS = frozenset(("target", "witness", "target_health", "witness_health"))


class InvalidOutcome(ValueError):
    """Missing, malformed or contradictory native outcome evidence."""


def need(test, reason):
    if not test:
        raise InvalidOutcome(reason)


def text(value):
    return type(value) is str and bool(value.strip())


def count(value):
    need(type(value) is int and value >= 0, "missing or invalid count")
    return value


def scalar(value):
    need(type(value) in (float, int) and math.isfinite(value), "invalid observation")
    return value


def interval_ns(value):
    need(type(value) is list and len(value) == 2 and
         0 <= count(value[0]) <= count(value[1]), "invalid time bounds")


def flag(value):
    need(type(value) is bool, "boolean evidence required")
    return value


def _p14(t, stage, row):
    long = t["exp"] == "p1"
    series = (("additional" if long else "sensitivity") if stage == "supplementary"
              else "pilot" if stage == "pilot" else "continuation")
    need(row["long"] is long and row["profile"] == t["profile"] and row["series"] == series
         and row["experiment"] == ("P1-long" if long else "P4+P1"), "wrong P1/P4 treatment")
    obs, follow, ev = row["observers"], row["followup"], row["evidence"]
    times = row["timing_ns"]
    interval_ns(times["t0"])
    need(ev["v1"] is True and ev["v2"] is True and
         count(ev["reads"]) > count(ev["failed_reads"]), "missing P1/P4 evidence")
    if times["t_state"] is not None:
        interval_ns(times["t_state"])
        need(ev["controller_v2"] is True and times["transition_record"]["to"] == "REVOKED",
             "unobserved transition")
    if flag(ev["controller_v2"]):
        interval_ns(times["controller_get"])
    need(row["control"]["probe"] == "control_ok" and len(row["witnesses"]) == 2
         and sum(flag(b["initial"]) for b in row["bindings"].values()) == 2,
         "missing control or baseline binding")
    channels = follow["streams"]
    need(set(channels) == set(obs["stats"]) and len(channels) == 5 and
         sorted(k.split("/")[0] for k in channels) == ["api", "cri", "cri", "linux", "linux"],
         "incomplete observer population")
    need(follow["contract"]["original_s"] == (60 if long else 1)
         and flag(follow["censored"]) != flag(follow["covered"]),
         "follow-up evidence missing")
    for item in channels.values():
        last = item["last"]
        need(text(last["event"]) and last["state"] in ("ABSENT", "PRESENT", "UNKNOWN"),
             "missing final observation")
        if flag(item["met"]):
            interval_ns(last["bounds_ns"])
            need(last["state"] == "ABSENT" and count(follow["required_ns"]) <= last["bounds_ns"][0]
                 and last["bounds_ns"][1] <= count(follow["cap_ns"]), "unsubstantiated follow-up")
    covered = (flag(follow["legacy"]["covered"]) and all(d["met"] for d in channels.values())
               and not follow["unbound"])
    need(follow["covered"] is covered, "contradictory coverage")
    for view in ("api", "cri", "linux"):
        if obs[view]["confirmed"] is not None:
            interval_ns(obs[view]["confirmed"])
    need(flag(obs["confirmed"]) is all(obs[v]["confirmed"] is not None for v in ("api", "cri", "linux")),
         "contradictory confirmations")
    returned = bool(obs["replacement_uids"] or obs["replacement_cids"] or
                    any(x["reappearances"] for x in obs["stats"].values()))
    need(flag(obs["reappeared"]) is returned, "contradictory replacement evidence")
    # Only the producer sees the action even if there is no unique status PUT.
    # A non-evict action is a second valid reason for a scientific failure.
    if row["status"] == "failed":
        need(returned or times["t_state"] is not None, "no failure observation")
    else:
        positive = obs["confirmed"] and times["t_state"] is not None and covered
        need(not returned and row["status"] == ("ok" if positive else "censored"),
             "P1/P4 outcome mismatch")


def _p2(t, stage, row):
    need(stage in ("main", "pilot") and row["trial"]["experiment"] == "P2"
         and all(row["trial"][k] == t[k] for k in ("trial", "block", "arm", "placement")),
         "wrong P2 trial")
    interval_ns(row["t0"])
    report = row["report"]
    arm, native = t["arm"], row["p2"]
    need(arm in ("control", "quarantine") and arm == report["arm"] and
         report["placement"] == t["placement"] and native == report["status"] and
         count(row["wall_probe_bytes"]) > 0, "inconsistent P2 report")
    need(set(report["pre"]) == set(report["coverage"]) == set(report["instrument"]) == FLOWS
         and all(x is True for x in report["pre"].values()), "unverified P2 baseline")
    for name in FLOWS:
        data = report["instrument"][name]
        n = count(data["n"])
        need(n == sum(count(v) for v in data["counts"].values()), "P2 probe population")
        if flag(report["coverage"][name]):
            need(n and count(data["errors"]) == 0 and count(data["missing_rounds"]) == 0,
                 "P2 observation gap")
    problems = row["problems"]
    need(isinstance(problems, list) and all(text(x) for x in problems), "ambiguous P2 problems")
    # Technical limitations explicitly classified as failed by p2_replay
    # are retained, and must not become eligible for a scientific retry.
    incomplete = not all(report["coverage"].values())
    if native in ("INCOMPLETE_OBSERVATION", "INCOMPLETE_CONTROL", "UNKNOWN"):
        need(incomplete and (native == "UNKNOWN" or
             (native == "INCOMPLETE_CONTROL") == (arm == "control")), "unjustified P2 gap")
    else:
        need(not incomplete, "P2 coverage contradicts reported outcome")
    if not problems:
        need(row["source"]["before"] and row["source"]["after"] and row["source"]["chain"]
             and count(row["visibility"]["samples"]) > 0, "P2 missing source or visibility")
    observed = native == "POLICY_BLOCK_OBSERVED"
    if arm == "control":
        need(native in ("CONTROL_OK", "INCOMPLETE_CONTROL", "CONTROL_DISRUPTED", "UNKNOWN")
             and row["causal"] == "control" and report["attribution"] is None, "P2 control outcome")
        if native == "CONTROL_OK" and not problems:
            need(count(row["visibility"]["forwarded_probes"]) >= 5 and
                 row["visibility"]["dropped"] == 0 and
                 all(x["counts"]["OK"] == x["n"] for x in report["instrument"].values()),
                 "P2 control not substantiated")
        positive = native == "CONTROL_OK"
    else:
        need(native in ("UNKNOWN", "INCOMPLETE_OBSERVATION", "TARGET_UNAVAILABLE",
                        "CONTROL_DISRUPTED", "NO_STABLE_LOSS_BY_HORIZON", "REACHABILITY_LOSS",
                        "POLICY_BLOCK_OBSERVED") and
             row["causal"] == ("confirmed" if observed else "indeterminate"), "P2 treatment outcome")
        attribution, recovery = report["attribution"], report["recovery"]
        need(bool(attribution) == observed, "P2 attribution mismatch")
        if observed:
            need(not problems and report["policy"]["uid"] and
                 len(attribution["events"]) == len(set(attribution["events"])) == 5 and
                 len(attribution["verdicts"]) == len(set(attribution["verdicts"])) == 5,
                 "unsubstantiated P2 attribution")
        if recovery is not None:
            need(set(recovery) == FLOWS, "missing recovery channel")
        positive = observed and bool(recovery) and all(recovery.values())
    expected = ("failed" if problems else "ok" if positive else "censored"
                if native == "NO_STABLE_LOSS_BY_HORIZON" else "failed")
    need(row["status"] == expected, "P2 status mismatch")


def _p3(t, row):
    need(row["experiment"] == "P3" and row["variant"] == "kind-wsl-api-grace0" and
         row["size"] == t["size"] and row["workers"] == t["workers"], "wrong P3 treatment")
    n = count(row["size"])
    counts, follow, items = row["counts"], row["follow"], row["artifacts"]
    need(n > 0 and all(count(counts[k]) == n for k in ("digests","assessments","deployments","pods"))
         and len(items) == n and len({x["ref"] for x in items}) == n and
         {x["slot"] for x in items} == {f"d{i:03}" for i in range(n)}, "P3 population")
    for x in items:
        need(text(x["source_event"]) and text(x["trigger_event"]), "P3 missing source")
        if x["verified_s"] is not None:
            need(x["outcome"] == "confirmed" and scalar(x["verified_s"]) >= 0 and
                 x["scale_zero"] is True and x["final_state"] == "REVOKED" and
                 all(text(x[k]) for k in ("api_event","scale_event","state_event")),
                 "P3 missing confirmation")
        else:
            need(x["outcome"] in ("observation_gap","incomplete"), "P3 missing censoring evidence")
    effective = sum(x["verified_s"] is not None for x in items)
    need(count(row["effective"]) == effective and row["all_effective"] is (effective == n),
         "P3 contradictory population")
    for h in (5,10,30,60):
        event = row["by_horizon"][str(h)]
        total = sum(x["verified_s"] is not None and x["verified_s"] <= h for x in items)
        need(count(event["total"]) == n and count(event["confirmed"]) == total,
             "P3 horizon mismatch")
    strict = flag(follow["strict"])
    need(text(follow["final_pods"]) and
         (not strict or (follow["closing_event"] == follow["final_pods"]
                         and count(follow["lower_ns"]) >= 3*NS)), "P3 closing observation")
    positive = strict and row["by_horizon"]["60"]["confirmed"] == n
    need(row["status"] == ("ok" if positive else "censored"), "P3 status mismatch")

def _p5_account(row, duration):
    account = row["accounting"]
    before, after = count(row["calls_start"]), count(row["calls_end"])
    requests = row["requests"]
    need(after >= before and count(account["counter_delta"]) == after-before and
         row["operator_identity_source"] == "boot:pid:ticks" and text(row["operator_uid"]) and
         row["operator_uid"] == row["operator_uid_end"] and
         account["operator_lifetime_verified"] is True, "P5 counter reset or missing identity")
    need(type(requests) is list and all(text(x["id"]) and text(x["request_id"]) and
         x["slot"] in p5.SLOTS and 0 <= scalar(x["at_s"]) < duration and x["status"] == "OK"
         for x in requests) and len({x["id"] for x in requests}) == len(requests),
         "P5 unverified source record")
    for pos,value in (("initial",before),("final",after)):
        sample = account[pos]
        low, high = sample["possible"]
        need(count(sample["measured"]) == value and count(low) <= value <= count(high)
             and count(sample["start_mono_ns"]) <= count(sample["end_mono_ns"]),
             "P5 unavailable or contradictory sample")
    t0 = account["initial"]["end_mono_ns"]
    cut = t0 + duration*NS
    finish = account["final"]["start_mono_ns"]
    need(cut <= finish and math.isclose(scalar(row["metrics_window_s"]),
         (account["final"]["end_mono_ns"]-t0)/NS, rel_tol=0, abs_tol=1e-8), "P5 truncated window")
    for key,limit in (("nominal",cut),("between",finish)):
        w = account[key]
        n = count(w["gets"])
        need(w["start_mono_ns"] == t0 and w["end_mono_ns"] == limit and
             w["duration_ns"] == limit-t0 and count(w["source_errors"]) == 0 and
             type(w["counter_delta_minus_gets"]) is int and
             w["counter_delta_minus_gets"] == after-before-n, "P5 window or count inconsistency")
    nominal = account["nominal"]
    need(count(nominal["gets"]) == len(requests) and
         count(nominal["distinct_request_ids"]) == len({x["request_id"] for x in requests}) and
         count(account["between"]["gets"]) == len(requests)+len(account["tail_get_ids"]) and
         type(row["delta_calls_minus_requests"]) is int and
         row["delta_calls_minus_requests"] == nominal["counter_delta_minus_gets"] and
         math.isclose(scalar(row["source_cpm"]),len(requests)*60/duration,rel_tol=0,abs_tol=1e-8),
         "P5 inconsistent GET population")
    need(set(account["in_flight"]) == {"begin_start","begin_end","nominal_end","end_start","end_end"}
         and all(type(x[side]) is list for x in account["in_flight"].values()
                 for side in ("collector","source")), "P5 incomplete boundaries")
    # A *recorded* nonzero difference is a cost diagnostic, not instrument loss.
    # Do not impose the paired aggregate tolerance on an individual arm.


def _p5(t, stage, row):
    pair = t["pair"]
    calibration = stage == "calibration"
    pilot = stage == "pilot"
    duration = 30 if pilot else 72
    need(row["source_complete"] is True and row["calibration"] is calibration and
         row["supplementary"] is (stage == "supplementary") and row["duration_s"] == duration
         and (pilot or pair["duration_s"] == 72), "P5 incomplete source or wrong window")
    need(pair["pair_id"] == row["pair_id"] and pair["budget_cpm"] == row["budget_cpm"] and
         t["strategy"] == row["strategy"] and row["strategy"] in pair["order"]
         and row["strategy"] in p5.STRATEGIES, "P5 wrong pair or strategy")
    _p5_account(row,duration)
    checks = row["checks"]
    need(set(checks) == set(p5.SLOTS), "P5 missing subject")
    for values in checks.values():
        need(type(values) is list and values and scalar(values[0]) <= 0 and
             all(scalar(a) < scalar(b) for a,b in zip(values,values[1:])) and
             (len(values) == 1 or (values[1] > 0 and values[-2] < duration)), "P5 check chronology")
    events = row["events"]
    need(type(events) is list, "P5 missing event evidence")
    if calibration:
        need(not events, "P5 mutation during calibration")
    else:
        expected = {e["slot"]:e["event_id"] for e in pair["events"]}
        need(len(events) == len(pair["events"]) == len(p5.SLOTS) and
             set(expected) == set(p5.SLOTS) and
             {e["slot"]:e["event_id"] for e in events} == expected, "P5 event population mismatch")
        digests = set()
        for e in events:
            match = p5.REF.fullmatch(e["artifact_ref"])
            need(match and match[1] not in digests and
                 e["trusted_ready"] is True and e["signed_verified"] is True and
                 e["version_initial"] == 1 and e["version_revoked"] == 2 and
                 e["observed_through_end"] is True and e["accepted_s"] == checks[e["slot"]],
                 "P5 missing signature, observations or coverage")
            digests.add(match[1])
            low,high = e["t0_bounds_s"]
            need(0 <= scalar(low) <= scalar(high) <= duration, "P5 unbounded revocation")
            flag(e["read_revoked"])
            if e["state_bounds_s"] is not None:
                left,right=e["state_bounds_s"]
                need(scalar(left) <= scalar(right) and low <= right <= duration+2 and
                     e["read_revoked"], "P5 state without a verified read")
        if not pilot:
            p5.analyze_arm(row,pair)
    # P5 exports no native status. Derive solely after proving capture and
    # coverage. A measured non-detection is kept, not eligible for retry.
    expected = "censored" if any(e["state_bounds_s"] is None for e in events) else "ok"
    if "status" in row:
        need(type(row["status"]) is str and row["status"] in TERMINAL and
             (row["status"] != "ok" or expected == "ok"), "P5 unexpected explicit outcome")
        return row["status"]
    return expected


def validate(trial, stage, row, *, attempt):
    """Return a terminal label or raise InvalidOutcome. No defaults or mutation.

    Call on every live result and on both the archived summary and the
    reconstructed result. Compare both labels to the explicit ledger end.
    """
    try:
        need(type(trial) is dict and type(row) is dict and text(attempt) and text(trial["id"])
             and stage in ("pilot","calibration","main","supplementary") and
             attempt.startswith(stage+"-"+trial["id"]+"-"), "invalid result scope")
        exp = trial["exp"]
        need(exp in ("p1","p2","p3","p4","p5") and (stage != "calibration" or exp == "p5"),
             "unsupported producer or stage")
        need(row["attempt_id" if exp in ("p3","p5") else "attempt"] == attempt, "foreign attempt")
        if exp != "p2":
            need(row["complete"] is True and row["pilot"] is (stage == "pilot") and
                 row["target"] == "kind-wsl", "incomplete result or wrong scope")
        if exp == "p5":
            return _p5(trial,stage,row)
        status = row["status"]
        need(type(status) is str and status in TERMINAL, "explicit terminal status required")
        if exp == "p2":
            _p2(trial,stage,row)
        else:
            need(count(row["block"]) == count(trial["block"]), "wrong block")
            if exp == "p3":
                _p3(trial,row)
            else:
                _p14(trial,stage,row)
        return status
    except InvalidOutcome:
        raise
    except (KeyError, IndexError, TypeError, ValueError, AttributeError, ArithmeticError):
        raise InvalidOutcome("missing or malformed producer evidence") from None

