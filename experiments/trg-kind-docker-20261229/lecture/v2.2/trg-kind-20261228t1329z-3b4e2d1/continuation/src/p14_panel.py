"""Agrégats P1/P4. Une observation par essai et un tirage par bloc entier."""
from __future__ import annotations

from collections import Counter, defaultdict
from functools import lru_cache
import math
import random
import statistics

from . import p14 as p

SEED = 20261227
DRAWS = 10_000
METRICS = tuple(p.contrasts(*([dict.fromkeys(("first", "confirmed", "cessation"))] * 3), None, None)) + (
    "linux_initial_minus_t0", "linux_initial_minus_state")
DIRECTIONS = ("before", "after", "indeterminate", "missing")


def quant(values, q):
    """Quantile interpolé linéairement, type 7."""
    at = (len(values)-1) * q
    lo = int(at)
    hi = min(len(values)-1, lo+1)
    return values[lo] + (at-lo) * (values[hi] - values[lo])


def seconds(interval):
    return [v / p.SECOND for v in interval] if interval else None


def wilson(k, n):
    if not n:
        return None
    z = 1.959963984540054
    prop = k / n
    center = (prop + z*z / (2*n)) / (1 + z*z/n)
    half = z * math.sqrt(prop*(1-prop)/n + z*z/(4*n*n)) / (1 + z*z/n)
    return [0 if not k else center - half, 1 if k == n else center + half]


@lru_cache(maxsize=32)
def resample(n, draws, seed):
    rng = random.Random(seed)
    return tuple(tuple(rng.choices(range(n), k=n)) for _ in range(draws))


def bootstrap(groups, rates=False, draws=DRAWS, seed=SEED):
    """Retourner l'enveloppe des IC marginaux des bornes mesurées.

    Le nombre de mesures peut différer par bloc, les mesures manquantes
    restent dans les effectifs. Les médianes sont conditionnelles aux valeurs
    observées. Les taux gardent les unités manquantes dans leurs bornes.
    """
    if len(groups) < 2:
        return None
    means = [[], []]
    for indices in resample(len(groups), draws, seed):
        selected = [s for index in indices for s in groups[index]]
        if not selected:
            continue
        if rates:
            lo, hi = zip(*selected)
            means[0].append(sum(lo)/len(lo))
            means[1].append(sum(hi)/len(hi))
        else:
            lo, hi = zip(*selected)
            means[0].append(statistics.median(lo))
            means[1].append(statistics.median(hi))
    if len(means[0]) < .95 * draws:
        return None
    return [quant(sorted(means[0]), .025), quant(sorted(means[1]), .975)]


def rates(samples, clustered, draws):
    output = {}
    for h in (10, 45, 90):
        bounds = defaultdict(list)
        counts = Counter()
        for block, interval in samples:
            if interval is None:
                flag = "missing"
            elif interval[1] <= h * p.SECOND:
                flag = "certain"
            elif interval[0] > h * p.SECOND:
                flag = "late"
            else:
                flag = "indeterminate"
            counts[flag] += 1
            bounds[block].append((int(flag == "certain"), int(flag != "late")))
        n, a, b = len(samples), counts["certain"], len(samples) - counts["late"]
        ratio = [a/n, b/n] if n else None
        if clustered:
            ci = bootstrap(list(bounds.values()), True, draws)
        else:
            ci = [wilson(a, n)[0], wilson(b, n)[1]] if n else None
        output[str(h)] = dict(n=n, certain=a, possible=b, late=counts["late"],
            indeterminate=counts["indeterminate"], missing=counts["missing"], rate=ratio, ci95=ci)
    return output


def describe(samples, metric, clustered, draws):
    orders = Counter(p.order(v) for _, v in samples)
    present = defaultdict(list)
    for block, v in samples:
        present[block]
        if v:
            present[block].append(v)
    vals = [v for _, v in samples if v]
    row = dict(n=len(vals), total=len(samples), median_s=None, iqr_s=None, ci95_s=None,
        p95_s=None, p99_s=None, orders={k: orders[k] for k in DIRECTIONS},
        rates=rates(samples, clustered, draws) if metric.endswith("_minus_t0") else {})
    if not vals:
        return row
    a, b = map(sorted, zip(*vals))
    row["median_s"] = seconds([statistics.median(a), statistics.median(b)])
    if len(vals) >= 2:
        row["q1_s"] = seconds([quant(a, .25), quant(b, .25)])
        row["q3_s"] = seconds([quant(a, .75), quant(b, .75)])
        row["iqr_s"] = seconds([max(0, quant(a, .75) - quant(b, .25)), quant(b, .75) - quant(a, .25)])
        row["ci95_s"] = seconds(bootstrap(list(present.values()), False, draws))
    # Deux valeurs attendues au-delà du quantile au minimum, sinon ne pas afficher.
    if len(vals) >= 40:
        row["p95_s"] = seconds([quant(a, .95), quant(b, .95)])
    if len(vals) >= 200:
        row["p99_s"] = seconds([quant(a, .99), quant(b, .99)])
    return row


def metrics(row):
    d = dict(row["global_contrasts_ns"])
    for k in ("t0", "state"):
        d["linux_initial_minus_" + k] = row["contrasts_ns"]["linux_stop_minus_" + k]
    return d


def group(items, draws, clustered=False):
    statuses = Counter(x["status"] for x in items)
    new = [set(x["observers"]["replacement_uids"]) for x in items]
    records = [(x["block"], metrics(x)) for x in items]
    instruments = defaultdict(list)
    for x in items:
        for name, cost in x["validation"]["observation_cost"].items():
            instruments[name.split("/")[0]].append(cost)
    summary = {}
    for name, values in instruments.items():
        periods = [x["cadence_median_ns"]/1e6 for x in values if x["cadence_median_ns"] is not None]
        samples = sum(x["samples"] for x in values)
        summary[name] = dict(samples=samples, unknown=sum(x["unknown"] for x in values),
            missing_periods_estimate=sum(x["missing_periods_estimate"] for x in values),
            mean_call_ms=sum(x["duration_ns"] for x in values)/samples/1e6 if samples else None,
            median_stream_period_ms=statistics.median(periods) if periods else None)
    all_metrics = {key: describe([(b, d.get(key)) for b, d in records], key, clustered, draws) for key in METRICS}
    return dict(n=len(items), attempts=[x["attempt"] for x in items],
                status={k: statuses[k] for k in ("ok", "failed", "censored")},
                new_uid_trials=sum(bool(v) for v in new), new_uids=sum(map(len, new)),
                observed_return_trials=sum(bool(x["observers"]["reappeared"]) for x in items),
                instruments=summary, metrics=all_metrics)


def panel(rows, draws=DRAWS):
    """rows = sorties validées de p14_replay.replay, un seul niveau (pilotes ou principal)."""
    rows = list(rows)
    has_main = any(r.get("pilot") is False for r in rows)
    omitted, shared, extra, replacements = [], [], [], []
    blocks, seen = defaultdict(dict), set()
    for r in rows:
        attempt = r.get("attempt")
        reason = None
        if has_main and r.get("pilot"):
            reason = "pilot_separated"
        elif not r.get("complete") or not r.get("validation", {}).get("matched"):
            reason = "incomplete_or_unverified"
        elif (r["long"], r["block"], r["profile"]) in seen:
            reason = "repeat_keep_first_complete"
        if reason:
            omitted.append(dict(attempt=attempt, reason=reason))
            continue
        seen.add((r["long"], r["block"], r["profile"]))
        for event in r["reappearances"]:
            replacements.append(dict(event, attempt=attempt, block=r["block"],
                                     profile=r["profile"], long=r["long"]))
        if r["long"]:
            extra.append(r)
        else:
            shared.append(r)
            blocks[r["block"]][r["profile"]] = metrics(r)
    complete = sorted(b for b, d in blocks.items() if set(d) == set(p.PROFILES))
    pairs = {}
    for key in METRICS:
        effects = {b: p.difference(d.get("grace0", {}).get(key), d.get("sigterm", {}).get(key))
                   for b, d in sorted(blocks.items())}
        result = describe(list(effects.items()), "", False, draws)
        result["effects_s"] = {str(b): seconds(v) for b, v in effects.items()}
        pairs[key] = result
    return dict(n_blocks=len(blocks), complete_blocks=len(complete), complete_block_ids=complete,
                omitted=omitted, replacements=replacements, paired=pairs,
                profiles={name: group([r for r in shared if r["profile"] == name], draws) for name in p.PROFILES},
                long=group(extra, draws), shared=group(shared, draws, True), draws=draws, seed=SEED)

