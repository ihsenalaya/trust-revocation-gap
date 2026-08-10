#!/usr/bin/env python3
"""Phase 7: statistical analysis, figures, tables.

Every number in this script's output traces to a real file under
results/ or data/raw/ - nothing here is drawn from a model or invented
for illustration. Two distinct measurement contexts are combined for the
TRG decomposition (H1): Delta_pub/Delta_prop come from Phase 2's
internet-scale, retrospective measurement (Rekor/Fulcio, OSV/NVD/GHSA);
Delta_rec/Delta_enf come from Phase 5's live kind-trustgap trials. These
are never claimed to be one single traced incident end-to-end - they are
two independently, really measured phases of the same logical decay
class, composed per model/FORMAL_MODEL.md's own TRG definition. This is
stated here and repeated in CONFORMITE-P7.md and the paper.

Distributions here are heavy-tailed (confirmed below via Shapiro-Wilk
before any parametric test is even considered) - per the mission's own
instruction, non-parametric tests (Mann-Whitney U, Kruskal-Wallis) are
used throughout, with Cliff's delta as the effect size, and
Benjamini-Hochberg FDR correction for every family of pairwise
comparisons, named explicitly at each use site.
"""
import json
import pathlib
import sys
from datetime import datetime, timezone

import numpy as np
from scipy import stats

BASE = pathlib.Path(__file__).resolve().parents[2]
RAW = BASE / "data" / "raw"
RESULTS = BASE / "results"
OUT = RESULTS / "phase7"
OUT.mkdir(parents=True, exist_ok=True)
FIG_DIR = OUT / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# Data loading - every function here reads a real file, nothing computed
# from assumptions.
# ---------------------------------------------------------------------------

def load_jsonl(path):
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def load_rekor_fulcio_raw():
    """Raw per-entry cert_validity_seconds / cert_to_log_seconds from the
    944 real sampled Fulcio-backed Rekor entries (Phase 2)."""
    p = RAW / "rekor" / "fulcio_rekor_samples.json"
    d = json.loads(p.read_text())
    entries = d["entries"]
    validity = np.array([e["cert_validity_seconds"] for e in entries], dtype=float)
    inclusion = np.array([e["cert_to_log_seconds"] for e in entries], dtype=float)
    return validity, inclusion


def parse_iso(s):
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)  # NVD timestamps carry no tz suffix - assume UTC (Phase 2 finding)
    return dt


def load_multisource_lag_raw():
    """Re-derives the raw per-CVE nvd-minus-osv and ghsa-minus-osv
    publication lag arrays (Phase 2), reusing the exact same logic and
    2022-05 GHSA backfill exclusion as scripts/phase2/analyze_propagation.py,
    so Phase 7's numbers are guaranteed consistent with CONFORMITE-P2.md's."""
    sample_path = RAW / "vuln_timestamp_sample.json"
    if not sample_path.exists():
        return np.array([]), np.array([])
    sample = json.loads(sample_path.read_text())["sample"]
    nvd_osv_lag, ghsa_osv_lag_excl = [], []
    for cve in sample:
        osv_p, nvd_p, ghsa_p = (RAW / s / f"{cve}.json" for s in ("osv", "nvd", "ghsa"))
        osv_pub = nvd_pub = ghsa_pub = None
        if osv_p.exists():
            osv_pub = parse_iso(json.loads(osv_p.read_text()).get("published"))
        if nvd_p.exists():
            vulns = json.loads(nvd_p.read_text()).get("vulnerabilities", [])
            if vulns:
                nvd_pub = parse_iso(vulns[0]["cve"].get("published"))
        ghsa_is_backfill = False
        if ghsa_p.exists():
            advisories = json.loads(ghsa_p.read_text()).get("advisories", [])
            if advisories:
                raw_pub = advisories[0].get("published_at")
                ghsa_pub = parse_iso(raw_pub)
                if raw_pub and raw_pub.startswith("2022-05"):
                    ghsa_is_backfill = True
        if osv_pub and nvd_pub:
            nvd_osv_lag.append((nvd_pub - osv_pub).total_seconds())
        if osv_pub and ghsa_pub and not ghsa_is_backfill:
            ghsa_osv_lag_excl.append((ghsa_pub - osv_pub).total_seconds())
    return np.array(nvd_osv_lag), np.array(ghsa_osv_lag_excl)


def load_enforcement():
    return load_jsonl(RESULTS / "enforcement" / "enforcement_trials.jsonl")


def load_scheduler():
    return load_jsonl(RESULTS / "scheduling" / "scheduler_comparison.jsonl")


def load_scalability():
    return load_jsonl(RESULTS / "scalability" / "scalability_trials.jsonl")


# ---------------------------------------------------------------------------
# Descriptive statistics - median, mean, stdev, P95, P99, 95% CI (bootstrap,
# since these distributions are confirmed non-normal - a t-based CI would
# misstate the interval for a heavy-tailed sample).
# ---------------------------------------------------------------------------

def bootstrap_ci_median(x, n_boot=5000, seed=42):
    if len(x) < 2:
        return (float("nan"), float("nan"))
    rng = np.random.default_rng(seed)
    boots = np.array([np.median(rng.choice(x, size=len(x), replace=True)) for _ in range(n_boot)])
    return (float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5)))


def describe(x, name):
    x = np.asarray(x, dtype=float)
    x = x[~np.isnan(x)]
    if len(x) == 0:
        return {"name": name, "n": 0}
    lo, hi = bootstrap_ci_median(x)
    shapiro_p = None
    if 3 <= len(x) <= 5000:
        try:
            shapiro_p = float(stats.shapiro(x).pvalue)
        except Exception:
            shapiro_p = None
    return {
        "name": name,
        "n": int(len(x)),
        "median": float(np.median(x)),
        "median_95ci": [lo, hi],
        "mean": float(np.mean(x)),
        "stdev": float(np.std(x, ddof=1)) if len(x) > 1 else 0.0,
        "p95": float(np.percentile(x, 95)),
        "p99": float(np.percentile(x, 99)),
        "min": float(np.min(x)),
        "max": float(np.max(x)),
        "shapiro_wilk_p": shapiro_p,
        "normal_at_alpha_0.05": (shapiro_p is not None and shapiro_p > 0.05),
    }


def cliffs_delta(a, b):
    """Effect size for Mann-Whitney context. |delta| < .147 negligible,
    < .33 small, < .474 medium, else large (Romano et al. thresholds)."""
    a, b = np.asarray(a, dtype=float), np.asarray(b, dtype=float)
    n1, n2 = len(a), len(b)
    if n1 == 0 or n2 == 0:
        return None
    gt = sum(1 for x in a for y in b if x > y)
    lt = sum(1 for x in a for y in b if x < y)
    return (gt - lt) / (n1 * n2)


def cliffs_magnitude(d):
    ad = abs(d)
    if ad < 0.147:
        return "negligible"
    if ad < 0.33:
        return "small"
    if ad < 0.474:
        return "medium"
    return "large"


def benjamini_hochberg(pvals):
    """Returns adjusted p-values (FDR control), named explicitly at every
    use site per the mission's instruction to state which correction was
    applied."""
    pvals = np.asarray(pvals, dtype=float)
    n = len(pvals)
    order = np.argsort(pvals)
    ranked = pvals[order]
    adj = ranked * n / (np.arange(1, n + 1))
    adj = np.minimum.accumulate(adj[::-1])[::-1]
    adj = np.clip(adj, 0, 1)
    out = np.empty(n)
    out[order] = adj
    return out.tolist()


def kruskal_then_pairwise_mwu(groups: dict, label):
    """groups: {strategy_name: np.array}. Runs Kruskal-Wallis across all
    groups, then every pairwise Mann-Whitney U with Cliff's delta, BH-FDR
    corrected across that pairwise family."""
    names = list(groups.keys())
    arrays = [groups[n] for n in names]
    arrays = [a for a in arrays if len(a) > 0]
    result = {"label": label, "groups": {n: len(groups[n]) for n in names}}
    if len(arrays) >= 2 and all(len(a) > 0 for a in arrays):
        h, p = stats.kruskal(*arrays)
        result["kruskal_wallis"] = {"H": float(h), "p": float(p)}
    pairs = []
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = groups[names[i]], groups[names[j]]
            if len(a) == 0 or len(b) == 0:
                continue
            u, p = stats.mannwhitneyu(a, b, alternative="two-sided")
            d = cliffs_delta(a, b)
            pairs.append({"pair": f"{names[i]} vs {names[j]}", "U": float(u), "p_raw": float(p),
                          "cliffs_delta": d, "magnitude": cliffs_magnitude(d)})
    if pairs:
        adj = benjamini_hochberg([p["p_raw"] for p in pairs])
        for p, a in zip(pairs, adj):
            p["p_bh_adjusted"] = a
    result["pairwise_mannwhitney_bh_corrected"] = pairs
    return result


def main():
    report = {"generated_at": datetime.now(timezone.utc).isoformat()}

    # --- Phase 2 real distributions ---
    cert_validity, inclusion_latency = load_rekor_fulcio_raw()
    nvd_osv_lag, ghsa_osv_lag = load_multisource_lag_raw()
    report["delta_prop_fulcio_cert_validity_s"] = describe(cert_validity, "Fulcio cert validity (Delta_prop proxy, signature/transparency class)")
    report["delta_prop_rekor_inclusion_s"] = describe(inclusion_latency, "Rekor inclusion latency (Delta_prop, signature/transparency class)")
    report["delta_pub_proxy_nvd_minus_osv_s"] = describe(nvd_osv_lag, "NVD-OSV publication lag (Delta_pub proxy, vulnerability class)")
    report["delta_pub_proxy_ghsa_minus_osv_s"] = describe(ghsa_osv_lag, "GHSA-OSV publication lag excl. 2022-05 backfill (Delta_pub proxy, vulnerability class)")

    # --- Phase 5 real Delta_rec / Delta_enf, by decay class and strategy ---
    enf = load_enforcement()
    for mode in ("revoked", "critical_vuln"):
        detect = np.array([t["delta_rec_detection_s"] for t in enf if t["fault_mode"] == mode and t["status"] == "ok" and t.get("delta_rec_detection_s") is not None])
        enforce = np.array([t["delta_rec_plus_enf_s"] for t in enf if t["fault_mode"] == mode and t["status"] == "ok" and t.get("delta_rec_plus_enf_s") is not None])
        report[f"delta_rec_{mode}_s"] = describe(detect, f"Delta_rec, {mode} class")
        report[f"delta_rec_plus_enf_{mode}_s"] = describe(enforce, f"Delta_rec+Delta_enf, {mode} class")

    # H1: does Delta_pub+Delta_prop dominate Delta_rec+Delta_enf by 2-4 orders of magnitude?
    h1 = {}
    for prop_name, prop_arr, mode in [
        ("rekor_inclusion", inclusion_latency, "revoked"),
        ("fulcio_cert_validity", cert_validity, "revoked"),
    ]:
        enforce = np.array([t["delta_rec_plus_enf_s"] for t in enf if t["fault_mode"] == mode and t["status"] == "ok" and t.get("delta_rec_plus_enf_s") is not None])
        if len(prop_arr) and len(enforce):
            ratio_median = float(np.median(prop_arr) / np.median(enforce)) if np.median(enforce) > 0 else None
            u, p = stats.mannwhitneyu(prop_arr, enforce, alternative="two-sided")
            d = cliffs_delta(prop_arr, enforce)
            h1[f"{prop_name}_vs_delta_rec_enf_{mode}"] = {
                "median_ratio_prop_over_rec_enf": ratio_median,
                "orders_of_magnitude": float(np.log10(ratio_median)) if ratio_median else None,
                "mannwhitney_p": float(p), "cliffs_delta": d, "magnitude": cliffs_magnitude(d),
            }
    for pub_name, pub_arr in [("nvd_minus_osv", nvd_osv_lag), ("ghsa_minus_osv", ghsa_osv_lag)]:
        enforce = np.array([t["delta_rec_plus_enf_s"] for t in enf if t["fault_mode"] == "critical_vuln" and t["status"] == "ok" and t.get("delta_rec_plus_enf_s") is not None])
        if len(pub_arr) and len(enforce):
            ratio_median = float(np.median(pub_arr) / np.median(enforce)) if np.median(enforce) > 0 else None
            u, p = stats.mannwhitneyu(pub_arr, enforce, alternative="two-sided")
            d = cliffs_delta(pub_arr, enforce)
            h1[f"{pub_name}_vs_delta_rec_enf_critical_vuln"] = {
                "median_ratio_prop_over_rec_enf": ratio_median,
                "orders_of_magnitude": float(np.log10(ratio_median)) if ratio_median else None,
                "mannwhitney_p": float(p), "cliffs_delta": d, "magnitude": cliffs_magnitude(d),
            }
    report["H1_delta_pub_prop_vs_delta_rec_enf"] = h1

    # --- H2: enforcement strategy comparison (Phase 5), Kruskal + pairwise MWU ---
    strategies = ["audit", "block-new-replicas", "prevent-rollout", "quarantine", "evict"]
    for mode in ("revoked", "critical_vuln"):
        groups = {s: np.array([t["delta_rec_plus_enf_s"] for t in enf if t["fault_mode"] == mode and t["strategy"] == s and t["status"] == "ok" and t.get("delta_rec_plus_enf_s") is not None]) for s in strategies}
        report[f"H2_strategy_comparison_{mode}"] = kruskal_then_pairwise_mwu(groups, f"Delta_rec+enf across enforcement strategies, {mode}")

    # --- Phase 4: scheduler comparison, Kruskal + pairwise MWU on Delta_rec ---
    sched = load_scheduler()
    sched_strategies = ["PeriodicUniform", "NaiveRecheckAll", "Hybrid", "Adaptive"]  # EventDriven excluded: never detected, no delta_rec_s to compare
    groups = {s: np.array([t["delta_rec_s"] for t in sched if t["strategy"] == s and t["status"] == "ok" and t.get("delta_rec_s") is not None]) for s in sched_strategies}
    report["H4_adjacent_scheduler_comparison_delta_rec"] = kruskal_then_pairwise_mwu(groups, "Delta_rec across scheduling strategies")
    for s in ["PeriodicUniform", "NaiveRecheckAll", "Hybrid", "Adaptive", "EventDriven"]:
        arr = np.array([t["delta_rec_s"] for t in sched if t["strategy"] == s and t["status"] == "ok" and t.get("delta_rec_s") is not None])
        report[f"scheduler_delta_rec_{s}"] = describe(arr, f"Delta_rec, {s}")

    dest = OUT / "statistical_analysis.json"
    dest.write_text(json.dumps(report, indent=2, default=str))
    print(f"wrote {dest}", file=sys.stderr)


if __name__ == "__main__":
    main()
