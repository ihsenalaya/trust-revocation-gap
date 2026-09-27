#!/usr/bin/env python3
"""Phase 7: statistical analysis, figures, tables.

Every number in this script's output traces to a real file under
results/ or data/raw/ - nothing here is drawn from a model or invented
for illustration. Two distinct measurement contexts are compared for H1:
external evidence-plane timing variables come from Phase 2's internet-scale,
retrospective measurement (Rekor/Fulcio, OSV/NVD/GHSA), while
Delta_rec/Delta_enf come from Phase 5's live kind-trustgap trials. These
are never claimed to be one single traced incident end-to-end.

Distributions here are heavy-tailed (confirmed below via Shapiro-Wilk
before any parametric test is even considered) - so non-parametric tests (Mann-Whitney U, Kruskal-Wallis) are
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
    so the numbers here are guaranteed consistent with that script's."""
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


def sign_breakdown(x, name):
    """Reports the real, signed distribution's negative/positive/zero
    fractions explicitly (keep the sign; never use abs() to conceal
    directionality). This disclosure is made whenever a signed quantity is subsequently summarized
    by a magnitude-only statistic (e.g. an ECDF of |x| for a log-scale
    plot, which cannot represent zero or negative values directly)."""
    x = np.asarray(x, dtype=float)
    n = len(x)
    if n == 0:
        return {"name": name, "n": 0}
    return {
        "name": name, "n": int(n),
        "n_negative": int((x < 0).sum()), "frac_negative": float((x < 0).sum() / n),
        "n_positive": int((x > 0).sum()), "frac_positive": float((x > 0).sum() / n),
        "n_zero": int((x == 0).sum()), "frac_zero": float((x == 0).sum() / n),
    }


def load_enforcement():
    return load_jsonl(RESULTS / "enforcement" / "enforcement_trials.jsonl")


def load_scheduler():
    # Reads the deduplicated N=30 flat file (one real trial per
    # (strategy, rep); a retry after a real infra failure supersedes it -
    # scripts/phase4/dedupe_scheduler_trials.py --out-flat), not the raw
    # JSONL directly, so this analysis never has to re-derive that dedup
    # logic itself or risk double-counting a retried rep.
    path = RESULTS / "scheduling" / "scheduler_comparison_deduped_n30.jsonl"
    if not path.exists():
        raise FileNotFoundError(
            f"{path} missing - run: python3 scripts/phase4/dedupe_scheduler_trials.py "
            "--raw scheduler_comparison_n30.jsonl --out scheduler_comparison_deduped_n30.json "
            "--out-flat scheduler_comparison_deduped_n30.jsonl"
        )
    return load_jsonl(path)


def load_scalability():
    # v2 is the strict-tau rerun (2026-08-11); the original
    # scalability_trials.jsonl (2026-08-09, pre-strict-tau code) is kept
    # for its own real, disclosed comparison (see the paper's Scalability
    # section), not deleted, but is no longer this figure's primary source.
    return load_jsonl(RESULTS / "scalability" / "scalability_trials_v2.jsonl")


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
    use site so that the correction applied is always stated."""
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


def tost_equivalence_bootstrap(a, b, margin, n_boot=5000, seed=42, alpha=0.05):
    """A non-significant
    Kruskal-Wallis/Mann-Whitney p-value is absence of evidence for a
    difference, not evidence of equivalence - p>0.05 must never be
    treated as proof of equivalence. This
    implements TOST (two one-sided tests) via the standard CI-inclusion
    rule: two samples are declared practically equivalent at level `alpha`
    if the (1-2*alpha) confidence interval of their median difference lies
    entirely within (-margin, +margin), a pre-declared smallest effect size
    of interest (SESOI). Bootstrap-based (nonparametric), consistent with
    this pipeline's preference for rank/bootstrap methods over normal-
    theory tests elsewhere.
    """
    a, b = np.asarray(a, dtype=float), np.asarray(b, dtype=float)
    if len(a) == 0 or len(b) == 0:
        return None
    rng = np.random.default_rng(seed)
    diffs = np.empty(n_boot)
    for i in range(n_boot):
        a_s = rng.choice(a, size=len(a), replace=True)
        b_s = rng.choice(b, size=len(b), replace=True)
        diffs[i] = np.median(a_s) - np.median(b_s)
    ci_lo, ci_hi = np.percentile(diffs, [100 * alpha, 100 * (1 - alpha)])
    observed_diff = float(np.median(a) - np.median(b))
    equivalent = bool(ci_lo > -margin and ci_hi < margin)
    return {
        "median_diff_a_minus_b": observed_diff,
        "n_a": len(a), "n_b": len(b),
        "sesoi_margin_s": margin,
        "tost_ci_90pct_of_diff": [float(ci_lo), float(ci_hi)],
        "equivalent_at_alpha_0.05": equivalent,
    }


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
    # NOT Delta_prop: Fulcio issues short-lived certs specifically to avoid
    # conventional revocation (Sigstore's own threat model). Cert validity
    # is a credential-validity window (W_credential) - how long a cert
    # stays cryptographically valid once issued - not how fast a
    # revocation/compromise event propagates to an observer. Reported here
    # as context only; deliberately excluded from every H1 propagation-vs-
    # reconciliation comparison below (see literature/BIBLIOGRAPHY_AUDIT.md,
    # A10).
    report["w_credential_fulcio_cert_validity_s"] = describe(cert_validity, "Fulcio credential validity window (W_credential, NOT Delta_prop - contextual only)")
    report["rekor_cert_to_log_integration_s"] = describe(inclusion_latency, "Rekor certificate-to-log integration interval (historical transparency-log timing proxy, NOT direct Delta_prop)")
    report["delta_pub_proxy_nvd_minus_osv_s"] = describe(nvd_osv_lag, "NVD-OSV publication lag (Delta_pub proxy, vulnerability class)")
    report["delta_pub_proxy_ghsa_minus_osv_s"] = describe(ghsa_osv_lag, "GHSA-OSV publication lag excl. 2022-05 backfill (Delta_pub proxy, vulnerability class)")
    # Sign disclosed explicitly and separately (Part E1) - describe() above
    # is computed on the real signed values (median/mean of a mostly-
    # positive-but-not-exclusively-positive sample), not a magnitude.
    report["sign_breakdown_nvd_minus_osv"] = sign_breakdown(nvd_osv_lag, "NVD-OSV lag sign breakdown")
    report["sign_breakdown_ghsa_minus_osv"] = sign_breakdown(ghsa_osv_lag, "GHSA-OSV lag sign breakdown")

    # --- Phase 5 real Delta_rec / Delta_enf, by decay class and strategy ---
    enf = load_enforcement()
    for mode in ("revoked", "critical_vuln"):
        detect = np.array([t["delta_rec_detection_s"] for t in enf if t["fault_mode"] == mode and t["status"] == "ok" and t.get("delta_rec_detection_s") is not None])
        enforce = np.array([t["delta_rec_plus_enf_s"] for t in enf if t["fault_mode"] == mode and t["status"] == "ok" and t.get("delta_rec_plus_enf_s") is not None])
        report[f"delta_rec_{mode}_s"] = describe(detect, f"Delta_rec, {mode} class")
        report[f"delta_rec_plus_enf_{mode}_s"] = describe(enforce, f"Delta_rec+Delta_enf, {mode} class")

    # H1: does at least one measured external evidence-plane component
    # exhibit larger characteristic latency than Delta_rec+Delta_enf?
    # Fulcio cert validity is deliberately NOT included here - it is a
    # credential-validity window, not a propagation-latency measurement
    # (see the comment above load of w_credential_fulcio_cert_validity_s).
    # Rekor certificate-to-log integration is a historical transparency-log
    # interval, not direct publication->availability->controller Delta_prop.
    h1 = {}
    for prop_name, prop_arr, mode in [
        ("rekor_cert_to_log", inclusion_latency, "revoked"),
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
    # TOST equivalence margin, pre-declared before computing any
    # equivalence result below (not tuned to the data): 1.0s = 20% of the
    # 5s staleness budget (tau) used throughout this study's experiments -
    # a difference smaller than this is one an operator running this
    # system at this tau would not perceive as a meaningfully different
    # detection latency.
    TOST_MARGIN_S = 1.0
    for mode in ("revoked", "critical_vuln"):
        groups = {s: np.array([t["delta_rec_plus_enf_s"] for t in enf if t["fault_mode"] == mode and t["strategy"] == s and t["status"] == "ok" and t.get("delta_rec_plus_enf_s") is not None]) for s in strategies}
        report[f"H2_strategy_comparison_{mode}"] = kruskal_then_pairwise_mwu(groups, f"Delta_rec+enf across enforcement strategies, {mode}")
        tost = {}
        for s in strategies:
            if s == "audit" or len(groups[s]) == 0 or len(groups["audit"]) == 0:
                continue
            tost[f"{s}_vs_audit"] = tost_equivalence_bootstrap(groups[s], groups["audit"], TOST_MARGIN_S)
        report[f"H2_tost_equivalence_vs_audit_{mode}"] = tost

    # --- Phase 4: scheduler comparison, Kruskal + pairwise MWU on Delta_rec ---
    sched = load_scheduler()
    sched_strategies = ["PeriodicUniform", "NaiveRecheckAll", "Hybrid", "Adaptive"]  # EventDriven excluded: never detected, no delta_rec_s to compare
    groups = {s: np.array([t["delta_rec_s"] for t in sched if t["strategy"] == s and t["status"] == "ok" and t.get("delta_rec_s") is not None]) for s in sched_strategies}
    report["H4_adjacent_scheduler_comparison_delta_rec"] = kruskal_then_pairwise_mwu(groups, "Delta_rec across scheduling strategies")
    for s in ["PeriodicUniform", "NaiveRecheckAll", "Hybrid", "Adaptive", "EventDriven"]:
        arr = np.array([t["delta_rec_s"] for t in sched if t["strategy"] == s and t["status"] == "ok" and t.get("delta_rec_s") is not None])
        report[f"scheduler_delta_rec_{s}"] = describe(arr, f"Delta_rec, {s}")

    # --- Real, controlled propagation experiment ---
    # results/phase10/propagation_trials.jsonl, 90 real trials across 5
    # conditions (normal/added_latency/intermittent_timeout/outage/recovery).
    # Aggregated here (not hand-computed in the paper) so
    # scripts/verify_result_statistics.py can check statistics against this same
    # JSON, the same discipline already applied to Tables 1 and 2.
    prop = load_jsonl(RESULTS / "phase10" / "propagation_trials.jsonl")
    prop_by_condition = {}
    for cond in ("normal", "added_latency", "intermittent_timeout", "outage", "recovery"):
        ok = [t for t in prop if t.get("condition") == cond and t.get("status") == "ok"]
        cond_report = {"n_trials": len(ok)}
        for key in ("delta_decision_to_publish_s", "delta_publish_to_commit_s",
                    "delta_prop_commit_to_available_s", "delta_wait_available_to_observed_s",
                    "delta_total_event_to_observed_s"):
            vals = [t[key] for t in ok if t.get(key) is not None]
            cond_report[key] = describe(vals, f"{cond}: {key}") if vals else {"name": key, "n": 0}
        prop_by_condition[cond] = cond_report
    report["G_controlled_propagation_by_condition"] = prop_by_condition

    # --- Fair cost-normalized scheduler comparison ---
    # A naive "calls during the detection window" metric is circular with
    # detection latency itself (a shorter detection window mechanically
    # yields a higher nominal calls/minute for the same absolute call
    # count - found and rejected during the analysis). The real, non-circular cost signal is each
    # scheduler's STEADY-STATE query rate at the same tau, measured
    # independently by the Phase 6 scalability rate-sweep (a fixed 45s
    # measurement window, with no fault/detection event at all) -
    # results/scalability/scalability_trials_v2.jsonl's rate-tau5-n10[-strategy]
    # configs. Pairing that with Table 2's real median detection latency at
    # the same tau=5s gives the fair comparison: does a scheduler buy lower latency, and at what real, measured
    # cost, not "is latency lower" alone.
    scal = load_scalability()
    cost_label_map = {"PeriodicUniform": "rate-tau5-n10", "NaiveRecheckAll": "rate-tau5-n10-naiverecheckall", "Adaptive": "rate-tau5-n10-adaptive"}
    cost_latency = {}
    for s, label in cost_label_map.items():
        match = [t for t in scal if t.get("config_label") == label and t.get("status") == "ok"]
        detect = [t["delta_rec_s"] for t in sched if t["strategy"] == s and t["status"] == "ok" and t.get("delta_rec_s") is not None]
        if not match or not detect:
            continue
        calls_per_min = match[-1]["achieved_rate_per_object_hz"] * 60
        cost_latency[s] = {
            "steady_state_calls_per_min_tau5": calls_per_min,
            "median_delta_rec_s_tau5": float(np.median(detect)),
            "s_of_latency_per_call_per_min": float(np.median(detect)) / calls_per_min if calls_per_min else None,
        }
    report["J_cost_normalized_scheduler_comparison_tau5"] = cost_latency

    dest = OUT / "statistical_analysis.json"
    dest.write_text(json.dumps(report, indent=2, default=str))
    print(f"wrote {dest}", file=sys.stderr)


if __name__ == "__main__":
    main()
