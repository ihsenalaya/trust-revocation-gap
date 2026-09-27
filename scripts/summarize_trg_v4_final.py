#!/usr/bin/env python3
"""Summarize the final trg-v4-final corrective campaign from raw JSONL files."""
from __future__ import annotations

import json
import pathlib
import statistics
from collections import defaultdict


BASE = pathlib.Path(__file__).resolve().parent.parent
CAMPAIGN_ID = "trg-v4-final"
OUT_PATH = BASE / "results" / "campaigns" / CAMPAIGN_ID / "final_summary.json"

PATHS = {
    "e1": BASE / "results" / "phase10" / f"e2e_trials_{CAMPAIGN_ID}.jsonl",
    "e2": BASE / "results" / "enforcement" / f"eviction_trials_{CAMPAIGN_ID}.jsonl",
    "e3": BASE / "results" / "enforcement" / f"quarantine_stable_trials_{CAMPAIGN_ID}.jsonl",
    "e4": BASE / "results" / "scheduling" / f"matched_budget_scheduler_{CAMPAIGN_ID}.jsonl",
    "e5": BASE / "results" / "scalability" / f"scalability_matrix_{CAMPAIGN_ID}.jsonl",
}


def load_jsonl(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def ok(rows: list[dict]) -> list[dict]:
    return [row for row in rows if row.get("status") == "ok"]


def describe(values: list[float]) -> dict:
    values = [v for v in values if v is not None]
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "median": statistics.median(values),
        "mean": statistics.mean(values),
        "min": min(values),
        "max": max(values),
    }


def summarize_e1_e2(rows: list[dict]) -> dict:
    rows = ok(rows)
    return {
        "ok_n": len(rows),
        "zero_running_revoked_digest_n": sum(1 for r in rows if r.get("revoked_digest_running_count_after") == 0),
        "delta_t0_to_effective_s": describe([r.get("delta_t0_to_effective_s") for r in rows]),
        "delta_state_to_effective_s": describe([r.get("delta_state_to_effective_s") for r in rows]),
    }


def summarize_e3(rows: list[dict]) -> dict:
    rows = ok(rows)
    return {
        "ok_n": len(rows),
        "pre_success_streak_min": min([r.get("pre_successful_probe_streak", 0) for r in rows], default=0),
        "post_failure_streak_min": min([r.get("post_consecutive_failed_probe_streak", 0) for r in rows], default=0),
        "stable_block_confirmed_n": sum(1 for r in rows if r.get("t_effective") == r.get("t_stable_block")),
    }


def summarize_e4(rows: list[dict]) -> dict:
    cells = defaultdict(list)
    for row in ok(rows):
        cells[(str(row.get("target_budget_calls_per_min")), row.get("strategy"))].append(row)
    out = {}
    for (budget, strategy), trials in sorted(cells.items()):
        out[f"budget_{budget}_{strategy}"] = {
            "ok_n": len(trials),
            "actual_calls_per_min": describe([r.get("actual_calls_per_min") for r in trials]),
            "detection_latency_s": describe([r.get("detection_latency_s") for r in trials]),
            "strict_tau_compliant_n": sum(1 for r in trials if r.get("strict_tau_compliant")),
            "actual_query_rate_mismatch_pct": describe([r.get("actual_query_rate_mismatch_pct") for r in trials]),
        }
    return out


def summarize_e5(rows: list[dict]) -> dict:
    cells = defaultdict(list)
    for row in ok(rows):
        cells[(row.get("worker_count"), row.get("resource_count"))].append(row)
    out = {}
    for (workers, resources), trials in sorted(cells.items()):
        out[f"workers_{workers}_resources_{resources}"] = {
            "ok_n": len(trials),
            "throughput": describe([r.get("throughput") for r in trials]),
            "external_calls": describe([r.get("external_calls") for r in trials]),
            "strict_tau_violation_rate": describe([r.get("strict_tau_violation_rate") for r in trials]),
            "T_queue_s": describe([r.get("T_queue_s") for r in trials]),
            "T_collector_s": describe([r.get("T_collector_s") for r in trials]),
            "T_verification_s": describe([r.get("T_verification_s") for r in trials]),
            "T_status_s": describe([r.get("T_status_s") for r in trials]),
            "T_total_s": describe([r.get("T_total_s") for r in trials]),
        }
    return out


def build_summary() -> dict:
    summary = {
        "campaign_id": CAMPAIGN_ID,
        "sources": {key: str(path.relative_to(BASE)) for key, path in PATHS.items()},
        "E1_full_chain_strong": summarize_e1_e2(load_jsonl(PATHS["e1"])),
        "E2_dedicated_eviction": summarize_e1_e2(load_jsonl(PATHS["e2"])),
        "E3_stable_quarantine": summarize_e3(load_jsonl(PATHS["e3"])),
        "E4_matched_budget_scheduler": summarize_e4(load_jsonl(PATHS["e4"])),
        "E5_scalability_matrix": summarize_e5(load_jsonl(PATHS["e5"])),
    }
    return summary


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    summary = build_summary()
    if args.check:
        if not OUT_PATH.exists() or json.loads(OUT_PATH.read_text()) != summary:
            print("FAIL: v4 summary is missing or stale")
            return 1
        print("PASS: v4 summary matches archived observations")
        return 0
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(OUT_PATH.relative_to(BASE))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
