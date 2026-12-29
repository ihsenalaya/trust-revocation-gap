#!/usr/bin/env python3
"""RQ4 hors ligne. Entrées publiables p5_review.py et export22.py. Aucun accès aux traces privées."""
import argparse
import csv
import json
import math
import random
import re
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from statistics import mean, median

BUDGETS = 120, 180
STRATS = U, A = "PeriodicUniform", "Adaptive"
CLASSES = "High", "Medium", "Low"
SLOTS = {f"{c.lower()}-{i}": c for c in CLASSES for i in range(1, 5)}
WINDOWS = "nominal", "between"
HORIZONS = 5, 10, 20, 30
NS = 10**9
HIST, NEW, TOTAL, DIAG = "historical", "continuation", "cumulative", "supplementary"


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def flag(s):
    need(s in ("True", "False"), "booléen manquant ou invalide")
    return s == "True"


def count(s):
    n = int(s)
    need(n >= 0, "effectif négatif")
    return n


def near(x, y):
    return math.isclose(float(x), float(y), abs_tol=1e-10, rel_tol=1e-10)


def read(folder, name, size=None):
    if size == 0:
        need(not (folder / f"p5-{name}.csv").exists(), "table non annoncée")
        return []
    with (folder / f"p5-{name}.csv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    need(size is None or len(rows) == size, "dimension incohérente de " + name)
    return rows


def indexed(rows, *keys):
    index = {tuple(r[k] for k in keys): r for r in rows}
    need(len(index) == len(rows), "clé dupliquée")
    return index


def schedule():
    """Ordre et calendrier du plan p5v3 accéléré. Les décalages de chauffe ont leur propre graine."""
    rng = random.Random("trg.p5.v2:20261227")
    plans = []
    for b in BUDGETS:
        orders = [STRATS, STRATS[::-1]] * 15
        rng.shuffle(orders)
        for i, order in enumerate(orders, 1):
            offsets = {s: rng.randrange(10000, 28000) / 1000 for s in SLOTS}
            plans.append((f"p5v3-{b}-{i:02}", b, order, offsets))
    rng.shuffle(plans)
    return plans


@dataclass
class Arm:
    windows: dict = field(default_factory=dict)  # fenêtre -> GET, durée en ns
    increments: int = 0
    source_errors: int = 0
    gets: dict = field(default_factory=dict)     # classe -> GET nominaux
    events: dict = field(default_factory=dict)   # cible -> bornes, horizons, censure, disjonction historique
    checks: dict = field(default_factory=dict)   # cible -> intervalles, >tau, >20, maximum, ouverte
    times: dict = field(default_factory=dict)    # début relatif du POST, contrôle du plan


@dataclass
class Pair:
    stratum: str
    alias: str
    design: tuple
    status: str
    arms: dict = field(default_factory=dict)

    @property
    def budget(self):
        return self.design[1]

    def gap(self, window):
        return gap(*(rate([self.arms[s]], window) for s in STRATS))

    def matched(self, window):
        return all(arm.windows[window][0] == arm.increments for arm in self.arms.values())


def rate(arms, window):
    return sum(a.windows[window][0] for a in arms)*60*NS / sum(a.windows[window][1] for a in arms)


def gap(u, a):
    return 2*abs(u-a)/(u+a) if u+a else None


def check_arm(pair, s, arm):
    """L'alias NEW suit le plan. Vérifier aussi ses 12 horaires contre les 60 calendriers."""
    need(set(arm.checks) == set(arm.times) == set(arm.events) == set(SLOTS), "cibles incomplètes")
    need(set(arm.gets) == set(CLASSES) and set(arm.windows) == set(WINDOWS), "classe ou fenêtre absente")
    ng, nd = arm.windows["nominal"]
    bg, bd = arm.windows["between"]
    need(nd == 72*NS and bd >= nd and bg >= ng == sum(arm.gets.values()), "durées ou GET incohérents")
    distances = sorted((sum((arm.times[k]-expected[k])**2 for k in SLOTS), label)
                       for label, _, _, expected in schedule())
    need(distances[0][0] < distances[1][0] and distances[0][1] == pair.design[0],
         "calendrier ambigu ou incompatible avec la paire prévue")
    for k in SLOTS:
        n, late, long, maximum, opened = arm.checks[k]
        tau = (720 if s == U else 1080) // pair.budget
        need(n > 0 and 0 <= long <= late <= n and math.isfinite(maximum) and maximum > 0
             and (maximum > tau) == bool(late) and (maximum > 20) == bool(long), "fraîcheur incohérente")


def event(low, high, disjoint=False):
    """L'export 2.2 impose au moins 30 s de suivi des bras principaux, même en cas de censure."""
    if low is None:
        need(high is None, "censure ambiguë")
        return (30., 30.), ("no",)*4, True, disjoint
    need(0 <= low <= high < math.inf, "bornes non valides")
    outcomes = tuple("yes" if high <= h else "no" if low > h else "unknown" for h in HORIZONS)
    return (min(low, 30.), min(high, 30.)), outcomes, False, disjoint


def historical(root, plan):
    rows = read(root, "windows", 56)
    win = indexed(rows, "pair_id", "strategy")
    ev = indexed(read(root, "audit", 672), "pair_id", "strategy", "slot")
    fresh = indexed(read(root, "freshness", 672), "pair_id", "strategy", "slot")
    pairs, flagged = [], set()
    for i, design in enumerate(plan[:28]):
        label, b, order, offsets = design
        p = Pair(HIST, f"H{i+1:03}", design, "paired")
        for j, s in enumerate(order):
            w = win[label, s]
            need(rows[2*i+j] == w and int(w["budget_cpm"]) == b and flag(w["process_verified"]),
                 "ordre ou identité historique")
            arm = p.arms[s] = Arm()
            arm.increments, arm.source_errors = count(w["increments"]), count(w["get_errors"])
            need(arm.increments == int(w["counter_after"])-int(w["counter_before"]), "compteur historique")
            t = int(w["initial_end_ns"])
            for name, end in zip(WINDOWS, ("nominal_end_ns", "final_start_ns")):
                n, d = count(w[name+"_started"]), int(w[end])-t
                need(d > 0 and near(n*60*NS/d, w[name+"_get_per_minute"])
                     and arm.increments-n == int(w[name+"_counter_minus_get"]), "fenêtre historique")
                arm.windows[name] = n, d
            arm.gets = {c: count(w["nominal_"+c]) for c in CLASSES}
            for k, c in SLOTS.items():
                e, f = ev[label, s, k], fresh[label, s, k]
                need(all(r["attempt_id"] == w["attempt_id"] and r["criticality"] == c and
                         int(r["budget_cpm"]) == b for r in (e, f)), "liaison historique")
                x, y = int(e["post_start_mono_ns"]), int(e["post_end_mono_ns"])
                need(t <= x <= y <= t + 42*NS, "POST historique")
                arm.times[k] = (x-t)/NS
                need(near((arm.times[k]-offsets[k])*1000, e["window_offset_ms"]), "calendrier historique")
                l, h = max(0, int(e["api_last_start_mono_ns"])-y)/NS, (int(e["api_first_end_mono_ns"])-x)/NS
                need([l, h] == json.loads(e["api_s"]), "intervalle API historique")
                pl, ph = json.loads(e["put_utc_s"])
                apart = ph < l or pl > h
                need(apart == flag(e["disjoint"]), "disjonction incohérente")
                if apart:
                    flagged.add((label, s, k))
                arm.events[k] = event(l, h, apart)
                need(int(f["tau_s"]) == (720 if s == U else 1080)//b, "tau historique")
                arm.checks[k] = (count(f["gaps"]), count(f["over_tau"]), count(f["over_20"]),
                                 float(f["max_gap_s"]), flag(f["open_right"]))
                if j:
                    need(ev[label, order[0], k]["subject"] == e["subject"], "artefacts non appariés")
            check_arm(p, s, arm)
        pairs.append(p)
    disjoint = indexed(read(root, "disjoint", 7), "pair_id", "strategy", "slot")
    need(flagged == set(disjoint), "liste des disjonctions historiques")
    return pairs


def new_arm(tables, p, s, alias):
    arm = Arm()
    def row(table, *keys):
        r = tables[table][alias, *keys]
        need(r["strategy"] == s and r["pair"] == p.alias and r["pair_status"] == p.status
             and int(r["budget_cpm"]) == p.budget and r["status"] in ("ok", "failed", "censored")
             and r["protocol_version"] == "2.2-kind", "liaison nouvelle")
        return r
    evidence = row("diagnostics")
    arm.increments = int(evidence["after"])-count(evidence["before"])
    for name in WINDOWS:
        w = row("windows", name)
        n, d = count(w["gets"]), count(w["duration_ns"])
        end = "nominal_end_ns" if name == "nominal" else "final_start_ns"
        need(d > 0 and d == int(evidence[end])-int(evidence["initial_end_ns"])
             and near(n*60*NS/d, w["source_cpm"]) and arm.increments == count(w["counter_delta"])
             and int(w["delta_minus_gets"]) == arm.increments-n, "fenêtre nouvelle")
        arm.windows[name] = n, d
        if name == "nominal":
            arm.source_errors = count(w["source_errors"])
    for k, c in SLOTS.items():
        e, f = row("events", k), row("freshness", k)
        need(e["criticality"] == c == f["criticality"] and int(f["tau_s"]) == (720 if s == U else 1080)//p.budget,
             "classe ou tau nouveaux")
        arm.checks[k] = (count(f["gaps"]), count(f["over_tau"]), count(f["over_20"]),
                         float(f["max_gap_lower_bound_s"]), flag(f["right_censored"]))
        arm.times[k] = float(e["t0_low_s"])
        top = float(e["t0_high_s"])
        need(0 <= arm.times[k] <= top <= 42 and near(72-top, e["coverage_lower_s"]), "suivi insuffisant")
        if flag(e["censored"]):
            need(e["low_s"] == e["high_s"] == "", "latence imputée")
            v = event(None, None)
        else:
            v = event(float(e["low_s"]), float(e["high_s"]))
        need(all(near(v[0][i], e["restricted_"+z+"_s"]) for i, z in enumerate(("low", "high")))
             and v[1] == tuple(e[f"at_{h}s"] for h in HORIZONS), "bornes ou horizons incompatibles")
        arm.events[k] = v
    for c in CLASSES:
        r = row("arms-classes", c)
        arm.gets[c] = count(r["gets"])
        need(int(r["n"]) == 4 and int(r["censored"]) == sum(arm.events[k][2] for k in SLOTS if SLOTS[k] == c),
             "effectifs de classe")
    check_arm(p, s, arm)
    return arm


def continuation(root, plan):
    meta = json.loads((root / "p5-summary.json").read_text(encoding="utf-8"))
    need(meta["version"] == "2.2-kind" and meta["scope"] == "continuation_only"
         and meta["prior_prefix_verified"] is True and meta["required_pairs_per_budget"] == 30
         and meta["paired_cap_s"] == 30 and meta["horizons_s"] == list(HORIZONS)
         and meta["paired_bootstrap_draws"] == 5000, "export incompatible")
    def load(name):
        return read(root, name, meta["rows"][name])
    stages = {"main": NEW, "supplementary": DIAG}
    tables = {}
    for table, keys in (("diagnostics", ()), ("windows", ("window",)), ("events", ("slot",)),
                        ("freshness", ("slot",)), ("arms-classes", ("criticality",))):
        tables[table] = indexed([x for x in load(table) if x["stage"] in stages], "arm", *keys)
    reg = indexed(load("pairs"), "pair")
    need(len(reg) == 34, "plan de continuation incomplet")
    designs = plan[28:] + [next(d for d in plan[:28] if d[0] == "p5v3-"+scenario)
                           for scenario in ("180-20", "120-24")]
    pairs, used = [], set()
    for i, design in enumerate(designs, 1):
        alias = f"P{i:03}"
        row = reg[alias,]
        stratum = NEW if i <= 32 else DIAG
        p = Pair(stratum, alias, design, row["pair_status"])
        need(stages[row["stage"]] == stratum and p.budget == int(row["budget_cpm"])
             and row["scenario"] == (design[0][5:] if stratum == DIAG else "")
             and row["protocol_version"] == "2.2-kind", "paire hors plan")
        order = []
        for s, col in zip(STRATS, ("uniform", "adaptive")):
            key = row[col]
            if key:
                need(re.fullmatch("A[0-9]{3}", key) and key not in used, "alias de bras")
                used.add(key)
                order.append((key, s))
                p.arms[s] = new_arm(tables, p, s, key)
        valid = (("not_replayed",), ("one_arm",), ("paired", "order_mismatch", "subject_mismatch"))
        need(p.status in valid[len(p.arms)], "statut incompatible")
        if p.status == "paired":
            need(tuple(s for _, s in sorted(order)) == design[2], "ordre des bras")
            for name in WINDOWS:
                rel = p.gap(name)
                need((near(rel, row[name+"_relative_gap"]) if rel is not None else row[name+"_relative_gap"] == "")
                     and p.matched(name) == flag(row[name+"_reconciled"]), "contrôle nouvelle paire")
        pairs.append(p)
    for name, n in (("diagnostics", 1), ("windows", 2), ("events", 12), ("freshness", 12), ("arms-classes", 3)):
        need(len(tables[name]) == n*len(used), "bras sans paire")
    for stage, stratum in stages.items():
        sub = [p for p in pairs if p.stratum == stratum]
        need(Counter(p.status for p in sub) == meta["pair_status"][stage]
             and sum(len(p.arms) for p in sub) == meta["journal"][stage]["replayed"], "journal incohérent")
    return pairs, meta


def costs(group, b, pairs, window):
    valid = [p for p in pairs if p.status == "paired"]
    n = len(valid)
    out = dict(stratum=group, budget_cpm=b, window=window, registered=len(pairs), pairs=n,
               other_arms=sum(len(p.arms) for p in pairs if p.status != "paired"))
    rates = []
    for s, prefix in zip(STRATS, ("uniform_", "adaptive_")):
        arms = [p.arms[s] for p in valid]
        rates.append(rate(arms, window) if arms else None)
        out[prefix+"gets"] = sum(a.windows[window][0] for a in arms) if arms else None
        out[prefix+"duration_ns"] = sum(a.windows[window][1] for a in arms) if arms else None
        out[prefix+"increments"] = sum(a.increments for a in arms) if arms else None
        out[prefix+"cpm"] = rates[-1]
        out[prefix+"reconciled"] = sum(a.increments == a.windows[window][0] for a in arms)
    rel = gap(*rates) if n else None
    diff = sum(not p.matched(window) for p in valid)
    ind = [p.gap(window) for p in valid]
    threshold = rel <= 0.02 if rel is not None else None
    nominal = group == TOTAL and window == "nominal"
    strict = (n == len(pairs) == 30 and not diff and None not in ind and threshold is True) if nominal else None
    out.update(relative_gap=rel, aggregate_within_2pct=threshold, unreconciled_pairs=diff,
               individual_over_2pct=sum(x is not None and x > .02 for x in ind),
               individual_undefined=ind.count(None), strict_nominal_pass=strict)
    return out


def inventory(p):
    r = dict(stratum=p.stratum, pair=p.alias, budget_cpm=p.budget, design=p.design[0],
             scheduled_first=p.design[2][0], status=p.status, arms=len(p.arms))
    for s, label in zip(STRATS, ("uniform_", "adaptive_")):
        arm = p.arms.get(s)
        for w in WINDOWS:
            r[label+w+"_gets"] = arm.windows[w][0] if arm else None
            r[label+w+"_duration_ns"] = arm.windows[w][1] if arm else None
        r[label+"increments"] = arm.increments if arm else None
        r[label+"source_errors"] = arm.source_errors if arm else None
        r[label+"max_absolute_schedule_error_s"] = (max(abs(t-p.design[3][k]) for k,t in arm.times.items())
                                                    if arm else None)
    for name in WINDOWS:
        r[name+"_relative_gap"] = p.gap(name) if p.status == "paired" else None
        r[name+"_reconciled"] = p.matched(name) if p.status == "paired" else None
    return r


def classes(group, b, pairs, c, s):
    arms = [p.arms[s] for p in pairs]
    keys = [k for k in SLOTS if SLOTS[k] == c]
    ev = [a.events[k] for a in arms for k in keys]
    checks = [a.checks[k] for a in arms for k in keys]
    n = len(ev)
    total = sum(a.windows["nominal"][0] for a in arms)
    gets = sum(a.gets[c] for a in arms)
    r = dict(stratum=group, budget_cpm=b, criticality=c, strategy=s, pairs=len(pairs), n=n,
             censored=sum(v[2] for v in ev), gets=gets, nominal_share=gets/total if total else None,
             tau_s=(720 if s == U else 1080)//b, gaps=sum(f[0] for f in checks),
             over_tau=sum(f[1] for f in checks), over_20=sum(f[2] for f in checks),
             max_gap_lower_bound_s=max(f[3] for f in checks), open_right=sum(f[4] for f in checks),
             traces_over_20=sum(any(a.checks[k][2] for k in keys) for a in arms))
    for j, side in enumerate(("low", "high")):
        x = [v[0][j] for v in ev]
        r["restricted_mean_"+side+"_s"] = mean(x)
        r["restricted_median_"+side+"_s"] = median(x)
    for j, h in enumerate(HORIZONS):
        counts = Counter(v[1][j] for v in ev)
        for label in ("yes", "unknown", "no"):
            r[f"{label}_{h}s"] = counts[label]
        r[f"rate_low_{h}s"] = counts["yes"]/n
        r[f"rate_high_{h}s"] = (n-counts["no"])/n
    return r


def contrasts(p, c, drop):
    keys = [k for k in SLOTS if SLOTS[k] == c and not (drop and any(a.events[k][3] for a in p.arms.values()))]
    need(keys, "sensibilité sans cible")
    r = dict(stratum=p.stratum, budget_cpm=p.budget, pair=p.alias, criticality=c,
             scope="exclude_historical_disjoint" if drop else "all", slots=len(keys))
    def diff(bounds):
        r[name+"_low"] = mean(bounds(A, k)[0]-bounds(U, k)[1] for k in keys)
        r[name+"_high"] = mean(bounds(A, k)[1]-bounds(U, k)[0] for k in keys)
    name = "latency_s"
    diff(lambda s, k: p.arms[s].events[k][0])
    for j, h in enumerate(HORIZONS):
        name = f"rate_{h}s"
        def rates(s, k):
            label = p.arms[s].events[k][1][j]
            return label == "yes", label != "no"
        diff(rates)
    return r


@lru_cache(maxsize=32)
def draws(b, sizes):
    # Tirages identiques entre classes et critères. Les deux bras restent dans le même bloc.
    rng = random.Random(f"trg.p5.bootstrap.v1:20261227:{b}")
    groups = [range(sum(sizes[:i]), sum(sizes[:i+1])) for i in range(len(sizes)) if sizes[i]]
    return [tuple(i for ids in groups for i in rng.choices(ids, k=len(ids))) for _ in range(5000)]


def ci(b, sizes, low, high):
    n = len(low)
    need(sum(sizes) == n == len(high), "taille des blocs")
    if n < 10:
        return None, None
    def endpoint(values, idx):
        if min(values) == max(values):
            return values[0]
        return sorted(sum(values[i] for i in d)/n for d in draws(b, sizes))[idx]
    return endpoint(low, 125), endpoint(high, 4874)


def effects(group, rows):
    b = rows[0]["budget_cpm"]
    n = len(rows)
    r = dict(stratum=group, budget_cpm=b, criticality=rows[0]["criticality"], scope=rows[0]["scope"],
             pairs=n, slots=sum(x["slots"] for x in rows))
    for metric in ("latency_s", *(f"rate_{h}s" for h in HORIZONS)):
        lo = [x[metric+"_low"] for x in rows]
        hi = [x[metric+"_high"] for x in rows]
        r[metric+"_low"], r[metric+"_high"] = mean(lo), mean(hi)
        r[metric+"_ci95_low"], r[metric+"_ci95_high"] = ci(b, (n,), lo, hi)
        if metric == "latency_s":
            r["adaptive_faster"] = sum(x < 0 for x in hi)
            r["uniform_faster"] = sum(x > 0 for x in lo)
            r["indeterminate"] = n-r["adaptive_faster"]-r["uniform_faster"]
            sl, sh = None, None
            if group == TOTAL:
                nh = sum(x["stratum"] == HIST for x in rows)
                need(all(x["stratum"] == (HIST if i < nh else NEW) for i, x in enumerate(rows)),
                     "ordre des strates")
                sl, sh = ci(b, (nh, n-nh), lo, hi)
            r["stratified_ci95_low_s"], r["stratified_ci95_high_s"] = sl, sh
    return r


def validate_effects(old, new, meta, rows):
    hist = indexed([x for x in read(old, "sensitivity", 36) if x["metric"] == "api_s"],
                   "budget_cpm", "criticality", "scope")
    other = indexed(read(new, "paired-effects", meta["rows"]["paired-effects"]),
                    "stage", "budget_cpm", "criticality")
    for x in rows:
        group, full = x["stratum"], x["scope"] == "all"
        b, c = str(x["budget_cpm"]), x["criticality"]
        if group == HIST:
            ref = hist.pop((b, c, "all" if full else "matched_without_disjoint"))
            l, h = json.loads(ref["paired_difference_s"])
            cl, ch = json.loads(ref["ci95_s"])
            need(int(ref["pairs"]) == x["pairs"] and int(ref["matched_slots"]) == x["slots"], "effectif historique")
        elif group in (NEW, DIAG):
            ref = other.pop(("main" if group == NEW else "supplementary", b, c))
            l, h = ref["adaptive_minus_uniform_low_s"], ref["adaptive_minus_uniform_high_s"]
            cl, ch = ref["ci95_lower_s"], ref["ci95_upper_s"]
            need(int(ref["n_pairs"]) == x["pairs"], "effectif de continuation")
        else:
            continue
        need(near(l, x["latency_s_low"]) and near(h, x["latency_s_high"])
             and all(near(v, x[k]) if v != "" else x[k] is None for v, k in
                     ((cl, "latency_s_ci95_low"), (ch, "latency_s_ci95_high"))),
             "contraste ou intervalle non reproduit")
    need(not hist and not other, "contraste omis")


def aggregate(old, new):
    plan = schedule()
    pairs = historical(old, plan)
    more, meta = continuation(new, plan)
    pairs.extend(more)
    out = {"pairs": [inventory(p) for p in pairs], "costs": [], "classes": [], "effects": [], "contrasts": []}
    for group in (HIST, NEW, TOTAL, DIAG):
        members = (HIST, NEW) if group == TOTAL else (group,)
        for b in BUDGETS:
            sub = [p for p in pairs if p.stratum in members and p.budget == b]
            out["costs"].extend(costs(group, b, sub, w) for w in WINDOWS)
            paired = [p for p in sub if p.status == "paired"]
            if not paired:
                continue
            for c in CLASSES:
                out["classes"].extend(classes(group, b, paired, c, s) for s in STRATS)
                for drop in ((False, True) if group in (HIST, TOTAL) else (False,)):
                    rows = [contrasts(p, c, drop) for p in paired]
                    if group != TOTAL:
                        out["contrasts"].extend(rows)
                    out["effects"].append(effects(group, rows))
    validate_effects(old, new, meta, out["effects"])
    return out, meta


def fr(number, digits=3):
    return "n.d." if number is None else f"{number:.{digits}f}".replace(".", ",")


def bracket(low, high):
    return f"[{fr(low)} à {fr(high)}]"


def text_report(out, meta):
    C, E, T, P = out["costs"], out["effects"], out["classes"], out["pairs"]
    principal = [x for x in C if x["stratum"] == TOTAL and x["window"] == "nominal"]
    paired = [x for x in P if x["status"] == "paired" and x["stratum"] != DIAG]
    main = meta["journal"]["main"]
    complete = [x for x in E if x["stratum"] == TOTAL and x["scope"] == "all"]
    tbl = {(x["budget_cpm"], x["criticality"], x["strategy"]): x for x in T if x["stratum"] == TOTAL}
    n = sum(x["n"] for x in tbl.values())
    nh, nn = (sum(x["stratum"] == k for x in paired) for k in (HIST, NEW))
    diag = sum(x["stratum"] == DIAG and x["status"] == "paired" for x in P)
    unpaired = sum(x["other_arms"] for x in principal)
    excluded = sum(int(meta["journal"][s]["replayed"]) for s in ("pilot", "calibration"))
    ok = [str(x["budget_cpm"]) for x in principal if x["strict_nominal_pass"]]
    verdict = ("Les deux budgets satisfont le critère nominal strict." if len(ok) == 2 else
               f"Seul le budget de {ok[0]} GET/min satisfait le critère nominal strict." if ok else
               "Aucun budget ne satisfait le critère nominal strict.")
    invalid = int(main["invalid"])
    invalid_label = "tentative invalide" if invalid == 1 else "tentatives invalides"
    lines = [
        "## RQ4 — Coût des consultations et délai de révocation",
        "",
        f"**{verdict}** "
        + ("L'égalité opérationnelle des coûts reste non établie pour la comparaison globale. "
           if len(ok) != 2 else "") +
        "Chaque budget exige 30 paires, la concordance du compteur et des GET pour chaque bras "
        "et un écart agrégé ≤ 2 % de la moyenne des deux débits. "
        "Le plan compare les stratégies natives avec leurs réglages. "
        "À 120 puis 180 GET/min, τ vaut 6 puis 4 s pour PeriodicUniform (U) et 9 puis 6 s pour Adaptive (A). "
        "Aucun limiteur global partagé.",
        "",
        f"Le cumul descriptif associe {nh} paires historiques et {nn} nouvelles paires du même plan, "
        f"soit {n} événements. Hors cumul, on compte {excluded} bras de qualification, {diag}/2 paires "
        f"diagnostiques et {unpaired} bras principaux sans appariement valide. "
        f"Journal principal de continuation — {int(main['starts'])} départs, {int(main['replayed'])} "
        f"bras rejoués, {invalid} {invalid_label}, "
        f"{int(main['pending'])+int(main['terminal_without_mark'])} en attente de clôture ou de validation.",
        "",
        "| Budget | Fenêtre | Paires | GET U / A | GET/min U / A | Écart agrégé | Bras concordants |",
        "|---:|---|---:|---:|---:|---:|---:|",
    ]
    for x in C:
        if x["stratum"] != TOTAL:
            continue
        w = "72 s" if x["window"] == "nominal" else "Entre relevés"
        relative = fr(100*x["relative_gap"], 4) + " %" if x["relative_gap"] is not None else "n.d."
        lines.append(f"| {x['budget_cpm']} | {w} | {x['pairs']}/30 | {x['uniform_gets']} / {x['adaptive_gets']} "
                     f"| {fr(x['uniform_cpm'], 4)} / {fr(x['adaptive_cpm'], 4)} | {relative} | "
                     f"{x['uniform_reconciled']+x['adaptive_reconciled']}/{2*x['pairs']} |")
    p24 = next(x for x in paired if x["design"] == "p5v3-120-24")
    p20 = next(x for x in paired if x["design"] == "p5v3-180-20")
    lines += [
        "",
        "Les deux fenêtres commencent à la fin du relevé initial. La seconde finit au début du relevé final. "
        f"Sur 120-24 U, {p24['uniform_increments']} incréments pour {p24['uniform_nominal_gets']} GET nominaux "
        f"et {p24['uniform_between_gets']} entre relevés. Le GET tardif ne corrige pas le critère gelé. "
        f"Sur 180-20, l'écart individuel de {fr(100*p20['nominal_relative_gap'])} % est diagnostique.",
        "",
        "Les délais API utilisent les bornes monotones du POST et des lectures d'état, plafonnées à 30 s. "
        "Δ mesure la différence moyenne A − U sur les quatre cibles de la classe puis sur les paires. "
        "Un Δ négatif favorise A. Les IC à 95 % sont des enveloppes descriptives de 5 000 rééchantillonnages "
        "de paires entières, sans correction multiple. Le second IC maintient les effectifs de chaque campagne. "
        "À 5 s, le tableau donne les succès certains et les cas indéterminés entre parenthèses.",
        "",
        "| Budget | Classe | n par bras | ≤ 5 s U / A | Part des GET U / A (%) | Δ (s) | IC (s) | IC stratifié (s) |",
        "|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    for x in complete:
        b, c = x["budget_cpm"], x["criticality"]
        u, a = (tbl[b, c, s] for s in STRATS)
        rates = " / ".join(f"{r['yes_5s']} ({r['unknown_5s']})" for r in (u, a))
        shares = " / ".join(fr(100*r["nominal_share"], 1) if r["nominal_share"] is not None else "n.d."
                            for r in (u, a))
        lines.append(f"| {b} | {c} | {u['n']} | {rates} | {shares} | "
                     f"{bracket(x['latency_s_low'], x['latency_s_high'])} | "
                     f"{bracket(x['latency_s_ci95_low'], x['latency_s_ci95_high'])} | "
                     f"{bracket(x['stratified_ci95_low_s'], x['stratified_ci95_high_s'])} |")
    def crosses(low, high):
        return sum(x[low] <= 0 <= x[high] for x in complete)
    crude = crosses("latency_s_ci95_low", "latency_s_ci95_high")
    strat = crosses("stratified_ci95_low_s", "stratified_ci95_high_s")
    horizons = ", ".join(f"{sum(x[f'yes_{h}s'] for x in tbl.values())}/{n} à {h} s" for h in (10, 20, 30))
    censored = sum(x["censored"] for x in tbl.values())
    high = all(x["latency_s_high"] < 0 for x in complete if x["criticality"] == "High")
    low = all(x["latency_s_low"] > 0 for x in complete if x["criticality"] == "Low")
    pattern = ("Les bornes moyennes indiquent des délais plus courts avec A en High et plus longs en Low aux "
               "deux budgets. ") if high and low else ""
    strata = {(x["budget_cpm"], x["criticality"], x["stratum"]): x for x in E if x["scope"] == "all"}
    caution = ""
    for x in complete:
        b, c = x["budget_cpm"], x["criticality"]
        first, later = strata[b, c, HIST], strata.get((b, c, NEW))
        if later and (first["latency_s_high"] < 0 < later["latency_s_low"] or
                      later["latency_s_high"] < 0 < first["latency_s_low"]):
            caution = (f"Les strates peuvent diverger. À {b} en {c}, Δ passe de "
                       f"{bracket(first['latency_s_low'], first['latency_s_high'])} s "
                       f"sur les {first['pairs']} paires historiques à "
                       f"{bracket(later['latency_s_low'], later['latency_s_high'])} s "
                       f"sur les {later['pairs']} paires suivantes. ")
            break
    dropped = [x for x in E if x["stratum"] == TOTAL and x["scope"] != "all"]
    diff = max(abs(x[k]-y[k]) for x, y in zip(complete, dropped) for k in ("latency_s_low", "latency_s_high"))
    def excess(s, category):
        selected = [x for x in tbl.values() if x["strategy"] == s and x["criticality"] in category]
        return f"{sum(x['over_tau'] for x in selected)}/{sum(x['gaps'] for x in selected)}"
    errors = sum(x["uniform_source_errors"]+x["adaptive_source_errors"] for x in paired)
    lines += [
        "",
        f"{pattern}{caution}Zéro appartient à {crude}/6 IC ordinaires et {strat}/6 IC stratifiés. "
        f"Détections certaines — {horizons}. Événements censurés — {censored}. "
        "Le retrait symétrique des cibles touchées par les sept disjonctions historiques PUT UTC / API monotone "
        f"modifie les bornes de Δ d'environ {fr(diff)} s au maximum. Les horloges restent distinctes. "
        "L’analyse complémentaire [RQ4 sur les PUT](../p5-put/RQ4-put.md) rapproche les journaux liés et distingue UTC et temps monotone.",
        "",
        f"Intervalles au-delà de τ — U {excess(U, CLASSES)}, A High et Medium {excess(A, CLASSES[:2])}, "
        f"A Low {excess(A, ('Low',))}. Sur {sum(x['gaps'] for x in tbl.values())} intervalles, "
        f"{sum(x['over_20'] for x in tbl.values())} dépassent 20 s et {sum(x['open_right'] for x in tbl.values())} "
        "restent ouverts à droite. Ces observations brèves ne garantissent pas l'absence de famine. "
        f"Erreurs source nominales — {errors}. Reprises et caches sans mesure commune fiable.",
        "",
        "Les CSV `rq4-costs`, `rq4-classes` et `rq4-effects` séparent historique, continuation, cumul et diagnostics. "
        "Les CSV `rq4-pairs` et `rq4-contrasts` détaillent le plan et les contrastes par paire.",
        "",
    ]
    return "\n".join(lines)


def run(old, new, dest):
    need(not dest.exists() and not dest.is_symlink(), "DEST doit être neuf")
    out, meta = aggregate(old, new)
    report = text_report(out, meta)
    dest.mkdir(mode=0o700)
    for name, rows in out.items():
        with (dest / f"rq4-{name}.csv").open("x", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
    with (dest / "RQ4.md").open("x", encoding="utf-8") as stream:
        stream.write(report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for k in ("HIST", "NEW", "DEST"):
        parser.add_argument(k, type=Path)
    args = parser.parse_args()
    run(args.HIST, args.NEW, args.DEST)

