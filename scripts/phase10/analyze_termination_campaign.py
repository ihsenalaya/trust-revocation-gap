#!/usr/bin/env python3
"""Analyze the trg-v5-termination campaign: isolates the Pod-termination
grace-period contribution to the RQ2 state-to-effective interval by
comparing three workload termination profiles (default 30 s grace with a
SIGTERM-ignoring `sleep`, terminationGracePeriodSeconds: 0, and a
SIGTERM-handling process under the default grace period).

Statistics follow the paper's Section 5.6 conventions: median/IQR/P95 for
description, two-sided Mann-Whitney U with Cliff's delta for the
inferential comparison against the default profile.
"""
from __future__ import annotations

import json
import pathlib
import statistics

from scipy.stats import mannwhitneyu

BASE = pathlib.Path(__file__).resolve().parent.parent.parent
CAMPAIGN_ID = "trg-v5-termination"
OUT_DIR = BASE / "results" / "campaigns" / CAMPAIGN_ID
PATHS = {
    "default": BASE / "results" / "phase10" / f"e2e_trials_{CAMPAIGN_ID}.jsonl",
    "grace0": BASE / "results" / "phase10" / f"e2e_trials_{CAMPAIGN_ID}_grace0.jsonl",
    "sigterm": BASE / "results" / "phase10" / f"e2e_trials_{CAMPAIGN_ID}_sigterm.jsonl",
}


def load(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def ok(rows):
    return [r for r in rows if r.get("status") == "ok"]


def quantile(values, q):
    return statistics.quantiles(values, n=100, method="inclusive")[q - 1] if len(values) > 1 else values[0]


def describe(values):
    values = sorted(v for v in values if v is not None)
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "median": statistics.median(values),
        "iqr_low": quantile(values, 25) if len(values) > 1 else values[0],
        "iqr_high": quantile(values, 75) if len(values) > 1 else values[0],
        "mean": statistics.mean(values),
        "p95": quantile(values, 95) if len(values) > 1 else values[0],
    }


def cliffs_delta(a, b):
    n_a, n_b = len(a), len(b)
    more = sum(1 for x in a for y in b if x > y)
    less = sum(1 for x in a for y in b if x < y)
    return (more - less) / (n_a * n_b)


def compare(a, b):
    a = [v for v in a if v is not None]
    b = [v for v in b if v is not None]
    if len(a) < 2 or len(b) < 2:
        return {"n_a": len(a), "n_b": len(b)}
    u, p = mannwhitneyu(a, b, alternative="two-sided")
    return {"n_a": len(a), "n_b": len(b), "u": u, "p": p, "cliffs_delta": cliffs_delta(a, b)}


def build_summary() -> dict:
    rows = {profile: load(path) for profile, path in PATHS.items()}
    for profile, recs in rows.items():
        if (len(recs) != 30 or {r.get("rep") for r in recs} != set(range(30))
                or len({r.get("run_id") for r in recs}) != 30
                or any(r.get("status") != "ok" or r.get("termination_profile") != profile
                       or r.get("campaign_id") != CAMPAIGN_ID for r in recs)):
            raise ValueError(f"{profile}: expected 30 distinct successful current-campaign trials")
    summary = {"campaign_id": CAMPAIGN_ID, "n_by_profile": {p: len(r) for p, r in rows.items()}}

    fields = {
        "trg_total_s": "delta_t0_to_effective_s",
        "state_to_effective_s": "delta_state_to_effective_s",
        "state_to_delete_request_s": "delta_state_to_delete_request_s",
        "delete_request_to_pod_gone_s": "delta_delete_request_to_pod_gone_s",
        "pod_gone_to_effective_s": "delta_pod_gone_to_effective_s",
        "state_to_runtime_stop_s": "delta_state_to_runtime_stop_s",
    }
    for profile, recs in rows.items():
        summary[profile] = {name: describe([r.get(key) for r in recs]) for name, key in fields.items()}

    # Grace-period share: for `default` (grace=30s, SIGTERM ignored), the
    # delete-request -> pod-gone interval is dominated by the kubelet
    # waiting out the grace period. Report it as a fraction of the
    # state-to-effective interval, per-trial, not just at the medians.
    shares = []
    for r in rows["default"]:
        se = r.get("delta_state_to_effective_s")
        dg = r.get("delta_delete_request_to_pod_gone_s")
        if se and dg and se > 0:
            shares.append(dg / se)
    summary["default"]["delete_to_pod_gone_share_of_state_to_api_effective"] = describe(shares)

    # Inferential comparison: default vs. grace0, default vs. sigterm,
    # on the primary RQ2 endpoint (state-to-effective interval).
    summary["comparisons"] = {
        "default_vs_grace0_state_to_effective": compare(
            [r.get("delta_state_to_effective_s") for r in rows["default"]],
            [r.get("delta_state_to_effective_s") for r in rows["grace0"]],
        ),
        "default_vs_sigterm_state_to_effective": compare(
            [r.get("delta_state_to_effective_s") for r in rows["default"]],
            [r.get("delta_state_to_effective_s") for r in rows["sigterm"]],
        ),
        "grace0_vs_sigterm_state_to_effective": compare(
            [r.get("delta_state_to_effective_s") for r in rows["grace0"]],
            [r.get("delta_state_to_effective_s") for r in rows["sigterm"]],
        ),
    }

    summary["interpretation"] = {
        "role": "supplementary exploratory analysis; manuscript remains trg-v4-final",
        "state_to_effective_s": "stable API Pod-absence endpoint, not runtime stop",
        "state_to_runtime_stop_s": "first CRI zero sample of a subsequently confirmed stable sequence",
        "comparisons": "exploratory two-sided Mann-Whitney U; raw unadjusted p-values; retained profiles were not interleaved",
        "delete_to_pod_gone_share_of_state_to_api_effective": "includes termination and API-removal overhead; not the isolated grace-period contribution",
        "limitations_file": "results/campaigns/trg-v5-termination/retained_dataset_provenance.json",
    }
    return summary


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare the saved summary without rewriting it")
    args = parser.parse_args()
    summary = build_summary()
    if args.check:
        path = OUT_DIR / "termination_analysis.json"
        if not path.exists() or json.loads(path.read_text()) != summary:
            print("FAIL: saved termination summary is missing or stale")
            return 1
        print("PASS: termination summary matches retained raw data (exploratory supplement)")
        return 0
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_path = OUT_DIR / "termination_analysis.json"
    out_path.write_text(json.dumps(summary, indent=2, default=str) + "\n")
    print(json.dumps(summary, indent=2, default=str))
    print(f"\nwritten to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
