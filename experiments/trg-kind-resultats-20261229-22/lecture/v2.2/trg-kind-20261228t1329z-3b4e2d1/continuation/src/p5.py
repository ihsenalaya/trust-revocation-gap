"""P5 design, metric extraction and paired analysis for native TRG. No network I/O."""
import argparse
from collections import Counter
import json
import math
import random
import re
from statistics import mean, median
import sys

SEED = 20261227
BUDGETS = (60, 120)
FAST_BUDGETS = (120, 180)
STRATEGIES = ("PeriodicUniform", "Adaptive")
DIV = {"High": 2, "Medium": 1.5, "Low": 1}
SLOTS = {f"{c.lower()}-{i}": c for c in DIV for i in range(1, 5)}
DURATION = 180
HORIZONS = (5, 10, 20, 30)
TOLERANCE = .02
REF = re.compile(r"[A-Za-z0-9._:/-]+@sha256:([a-f0-9]{64})")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def number(value):
    require(type(value) in (int, float) and math.isfinite(value), "invalid number")
    return value


def count(value):
    require(type(value) is int and value >= 0, "missing or invalid count")
    return value


def settings(budget_cpm, strategy, criticality):
    """Return spec fields to merge with artifactRef and workload in the dedicated ATA."""
    require(budget_cpm in BUDGETS + FAST_BUDGETS and strategy in STRATEGIES and criticality in DIV,
            "unsupported configuration")
    uniform_s = 720 // budget_cpm
    degraded_s = 1080 // budget_cpm
    tau = degraded_s if strategy == "Adaptive" else uniform_s
    return dict(criticality=criticality, schedulingStrategy=strategy, stalenessBudget=f"{tau}s",
                sources=[dict(type="ControlledEvidence", degradedCeiling=f"{degraded_s}s",
                              untrustedCeiling="120s")],
                enforcementPolicy=dict(onRevoked="audit", onDegraded="audit", onUntrusted="audit"))


def candidates(accelerated=False):
    items = []
    for budget in FAST_BUDGETS if accelerated else BUDGETS:
        for strategy in STRATEGIES:
            fields = {c: settings(budget, strategy, c) for c in DIV}
            intervals = {}
            for c, spec in fields.items():
                tau = float(spec["stalenessBudget"][:-1])
                degraded = float(spec["sources"][0]["degradedCeiling"][:-1])
                intervals[c] = min(tau, degraded / DIV[c]) if strategy == "Adaptive" else tau
            items.append(dict(budget_cpm=budget, strategy=strategy, spec=fields,
                              nominal_interval_s=intervals,
                              nominal_cpm=sum(4 * 60 / i for i in intervals.values())))
    return items


def plan(seed=SEED, accelerated=False, preview60=False):
    """One event per subject. Neither ordering nor event times use the polling phase."""
    rng = random.Random(f"trg.p5.v2:{seed}" if accelerated else f"trg.p5.v1:{seed}")
    interval = (10000, 28000) if accelerated else (30000, 130000)
    pairs = []
    for budget in FAST_BUDGETS if accelerated else BUDGETS:
        orders = [STRATEGIES, STRATEGIES[::-1]] * 15
        rng.shuffle(orders)
        for i, order in enumerate(orders, 1):
            prefix = ("p5v2" if preview60 else "p5v3") if accelerated else "p5"
            pair_id = prefix + f"-{budget}-{i:02d}"
            events = [dict(slot=slot, criticality=c, event_id=f"{pair_id}-{slot}",
                           offset_ms=rng.randrange(*interval)) for slot, c in SLOTS.items()]
            pairs.append(dict(pair_id=pair_id, budget_cpm=budget, order=list(order),
                              events=sorted(events, key=lambda x: x["offset_ms"]),
                              duration_s=(60 if preview60 else 72) if accelerated else DURATION))
            if accelerated and not preview60:
                pairs[-1]["warmup_ms"] = random.Random(f"trg.p5.shift:{seed}:{pair_id}").randrange(4000)
    rng.shuffle(pairs)
    return pairs


def counter(metrics, strategy, skipped=False):
    """Parse only the dedicated label pair. An uninitialized series is unknown."""
    require(strategy in STRATEGIES, "strategy")
    key = "trustgap_collector_calls" + ("_skipped" if skipped else "") + "_total"
    values = []
    for line in metrics.splitlines():
        if not line.startswith(key + "{"):
            continue
        name, _, rest = line.partition("}")
        labels = re.findall(r'([a-zA-Z_]\w*)="([^"]*)"', name)
        if sorted(labels) == [("scheduling_strategy", strategy),
                              ("source_type", "ControlledEvidence")]:
            fields = rest.split()
            require(fields and len(fields) <= 2, "bad metric")
            v = float(fields[0])
            require(v.is_integer() and v >= 0, "bad count")
            values.append(int(v))
    require(len(values) == 1, "missing or duplicate metric")
    return values[0]


def distribution(values):
    data = sorted(values)
    if not data:
        return dict(n=0, median=None, q1=None, q3=None, iqr=None)
    def q(p):
        j = p * (len(data) - 1)
        return data[int(j)] + (j % 1) * (data[math.ceil(j)] - data[int(j)])
    return dict(n=len(data), median=median(data), q1=q(.25), q3=q(.75), iqr=q(.75) - q(.25))


def paired_mean_ci(values, seed, reps=5000):
    """Bootstrap one contrast per *whole* pair, with a reproducible resampling stream."""
    n = len(values)
    out = dict(n=n, mean=mean(values) if values else None, ci95=None)
    if n < 10:
        return out
    rng = random.Random(f"trg.p5.bootstrap.v1:{seed}")
    estimates = sorted(sum(rng.choices(values, k=n)) / n for _ in range(reps))
    out["ci95"] = [estimates[int(.025 * reps)], estimates[math.ceil(.975 * reps) - 1]]
    return out


def relative(a, b):
    return abs(a - b) * 2 / (a + b) if a + b else None


def analyze_arm(row, design):
    """Analyze a validated arm on one time axis, see inventory/P5.md for the schema."""
    strategy, budget = row["strategy"], design["budget_cpm"]
    require(strategy in design["order"] and row["pair_id"] == design["pair_id"], "bad arm")
    duration = design["duration_s"]
    require(row["complete"] is True and row["duration_s"] == duration, "window incomplete")
    require(row["operator_uid"] and row["operator_uid"] == row["operator_uid_end"], "restart")
    require(row["attempt_id"] and row["source_complete"] is True, "source incomplete")
    calls = count(row["calls_end"]) - count(row["calls_start"])
    skipped = None
    if row["skipped_end"] is not None and row["skipped_start"] is not None:
        skipped = count(row["skipped_end"]) - count(row["skipped_start"])
    require(calls >= 0 and (skipped is None or skipped >= 0), "counter reset")
    requests = row["requests"]
    require(len({x["id"] for x in requests}) == len(requests), "duplicate request")
    per_class = Counter()
    errors = 0
    for req in requests:
        require(req["slot"] in SLOTS and 0 <= number(req["at_s"]) < duration,
                "request outside arm")
        require(req["status"] in ("OK", "HTTP_ERROR", "UNKNOWN"), "request status")
        errors += req["status"] != "OK"
        per_class[SLOTS[req["slot"]]] += 1
    population = {o["slot"]: o for o in row["events"]}
    require(len(population) == len(row["events"]) and population.keys() == SLOTS.keys(),
            "need 12 distinct slots")
    digests, subjects, groups = set(), {}, {}
    for planned in design["events"]:
        slot = planned["slot"]
        obs = population[slot]
        match = REF.fullmatch(obs["artifact_ref"])
        require(match and match[1] not in digests, "duplicate or invalid digest")
        digests.add(match[1])
        subjects[slot] = obs["artifact_ref"]
        require(obs["trusted_ready"] is True and obs["signed_verified"] is True
                and obs["version_initial"] == 1 and obs["version_revoked"] == 2,
                "unverified event or stale source")
        t0 = number(obs["t0_s"])
        tl, th = map(number, obs.get("t0_bounds_s", [t0, t0]))
        require(0 <= tl <= th <= duration - max(HORIZONS)
                and obs["event_id"] == planned["event_id"], "wrong event or observation length")
        state = obs["state_bounds_s"]
        if state is None:
            require(obs["observed_through_end"] is True, "censoring needs coverage")
            lower = upper = duration - th  # Bound only, not a sampled latency.
        else:
            require(len(state) == 2 and number(state[0]) <= number(state[1])
                    and tl <= state[1] <= duration + 2, "bad state interval")
            lower, upper = max(0, state[0] - th), state[1] - tl
        c = planned["criticality"]
        tau = int(settings(budget, strategy, c)["stalenessBudget"][:-1])
        # Successful verified checks before and after the window close edge gaps.
        times = [number(t) for t in obs["accepted_s"]]
        require(times and all(a < b for a, b in zip(times, times[1:])), "check order")
        tail_unknown = times[-1] < duration
        require(times[0] <= 0 and (len(times) == 1 or (0 < times[1] and times[-2] < duration)),
                "need a single successful check before and at most one after the window")
        require(not tail_unknown or obs.get("observed_through_end") is True,
                "unknown trailing gap")
        gaps = [b - a for a, b in zip(times, times[1:])]
        if tail_unknown:
            gaps.append(duration-times[-1])
        groups.setdefault(c, []).append(dict(
            slot=slot, delay_bounds_s=[lower, upper] if state is not None else None,
            schedule_error_s=[t - planned["offset_ms"] / 1000 for t in (tl, th)], tau_s=tau,
            gaps=len(gaps), over_tau=sum(g > tau for g in gaps), max_gap_s=max(gaps),
            last_gap_lower_bound=tail_unknown,
            over_20=sum(g > 20 for g in gaps), detected=state is not None,
            at={h: ("yes" if state is not None and upper <= h else
                    "no" if state is None or lower > h else "unknown") for h in HORIZONS},
            restricted_s=[min(lower, max(HORIZONS)), min(upper, max(HORIZONS))]))
    summaries = {}
    for c, obs in groups.items():
        summaries[c] = dict(
            records=obs, censored=sum(not o["detected"] for o in obs),
            source_requests=per_class[c], share=per_class[c] / len(requests) if requests else None,
            gaps=sum(o["gaps"] for o in obs), over_tau=sum(o["over_tau"] for o in obs),
            over_20=sum(o["over_20"] for o in obs), max_gap_s=max(o["max_gap_s"] for o in obs),
            mean_restricted_s=[mean(o["restricted_s"][j] for o in obs) for j in (0, 1)],
            horizons={h: {key: sum(o["at"][h] == key for o in obs)
                          for key in ("yes", "no", "unknown")} for h in HORIZONS})
    return dict(pair_id=design["pair_id"], attempt_id=row["attempt_id"], budget_cpm=budget,
                strategy=strategy, subjects=subjects, classes=summaries, collector_calls=calls,
                calls_cpm=calls * 60 / duration, skipped=skipped, requests=len(requests),
                source_cpm=len(requests) * 60 / duration, source_errors=errors,
                retries=count(row["retries"]) if row.get("retries") is not None else None,
                batches=count(row["batches"]) if row.get("batches") is not None else None,
                discrepant_calls=calls - len(requests))


def analyze(rows, seed=SEED, accelerated=False):
    """Rows in execution order. Multiple valid attempts never silently replace one another."""
    designs = {p["pair_id"]: p for p in plan(seed, accelerated)}
    invalid, arms, seen = [], {}, set()
    for row in rows:
        try:
            require(row["attempt_id"] not in seen, "duplicate attempt")
            seen.add(row["attempt_id"])
            arm = analyze_arm(row, designs[row["pair_id"]])
            arms.setdefault(arm["pair_id"], []).append(arm)
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            invalid.append(dict(pair_id=row.get("pair_id"), attempt_id=row.get("attempt_id"),
                                reason=str(exc)))
    result = dict(invalid=invalid, arms=[a for pairs in arms.values() for a in pairs], budgets={})
    for budget in FAST_BUDGETS if accelerated else BUDGETS:
        paired, unmatched = [], []
        for p in designs.values():
            if p["budget_cpm"] != budget:
                continue
            half = arms.get(p["pair_id"], [])
            if not half:
                continue
            if [x["strategy"] for x in half] != p["order"] or half[0]["subjects"] != half[1]["subjects"]:
                unmatched.append(p["pair_id"])
                continue
            arm_map = {x["strategy"]: x for x in half}
            u, a = [arm_map[s] for s in STRATEGIES]
            deltas = {}
            for c in DIV:
                ul, uh = u["classes"][c]["mean_restricted_s"]
                al, ah = a["classes"][c]["mean_restricted_s"]
                deltas[c] = [al - uh, ah - ul]
            paired.append(dict(pair_id=p["pair_id"], attempts=[x["attempt_id"] for x in half],
                               delta_restricted_s=deltas, cpm=[u["source_cpm"], a["source_cpm"]],
                               calls_cpm=[u["calls_cpm"], a["calls_cpm"]],
                               rel=relative(u["source_cpm"], a["source_cpm"]),
                               reconciled=all(x["discrepant_calls"] == 0 for x in half)))
        rel = relative(*(sum(pair["cpm"][i] for pair in paired) for i in (0, 1)))
        target = [mean(pair["cpm"][i] for pair in paired) if paired else None for i in (0, 1)]
        contrasts = {c: {label: paired_mean_ci([p["delta_restricted_s"][c][j] for p in paired],
                                               f"{seed}:{budget}")
                         for j, label in enumerate(("lower", "upper"))} for c in DIV}
        result["budgets"][budget] = dict(
            planned_pairs=30, observed_pairs=len(paired), unmatched=unmatched, pairs=paired,
            source_cpm_by_strategy=dict(zip(STRATEGIES, target)), relative_gap=rel,
            dispersion=distribution([p["rel"] for p in paired if p["rel"] is not None]),
            comparable_rates=bool(len(paired) == 30 and rel is not None and rel <= TOLERANCE
                                  and all(p["rel"] is not None and p["reconciled"] for p in paired)),
            shared_limiter=False, contrast_adaptive_minus_uniform_s=contrasts)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["plan", "analyze"])
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--accelerated", action="store_true")
    args = parser.parse_args()
    if args.command == "plan":
        result = dict(seed=args.seed, origin="proposed_design_only", candidates=candidates(args.accelerated),
                      pairs=plan(args.seed, args.accelerated))
    else:
        result = analyze([json.loads(line) for line in sys.stdin if line.strip()], args.seed, args.accelerated)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
