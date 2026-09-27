#!/usr/bin/env python3
"""results/scheduling/scheduler_comparison.jsonl contains
55 raw records for 5 schedulers x 10 reps, not 50, because 5 reps hit a real
infrastructure error (kubectl API timeouts/errors - see records with
status=="error") and were retried; the retry was appended to the file rather
than replacing the failed attempt. Both are real and neither is deleted here.

This script derives the canonical N=10-per-scheduler sample the paper's
Table 2 caption claims: for each (strategy, rep) pair, the LAST record wins
(the retry, when one exists, supersedes the earlier infra failure). The raw
JSONL is never modified - this is a read-only derivation, run to regenerate
results/scheduling/scheduler_comparison_deduped_n10.json from the immutable
raw log.
"""
import argparse
import json
import pathlib
import statistics

BASE = pathlib.Path(__file__).resolve().parent.parent.parent
SCHED_DIR = BASE / "results" / "scheduling"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw", default="scheduler_comparison.jsonl",
                         help="raw JSONL filename under results/scheduling/ (default: the original N=10 run)")
    parser.add_argument("--out", default="scheduler_comparison_deduped_n10.json",
                         help="aggregate-summary output filename under results/scheduling/")
    parser.add_argument("--out-flat", default=None,
                         help="optional: also write the deduplicated per-trial records as flat JSONL "
                              "(one real trial per (strategy,rep), retries superseding failures) - "
                              "this is what scripts/phase7/analyze_and_plot.py's load_scheduler() should "
                              "read for a clean N/scheduler sample, instead of re-deriving the same "
                              "dedup logic a second time downstream.")
    args = parser.parse_args()
    raw_path = SCHED_DIR / args.raw
    out_path = SCHED_DIR / args.out

    lines = [json.loads(l) for l in raw_path.read_text().splitlines() if l.strip()]

    by_rep = {}
    order = []
    for d in lines:
        key = (d["strategy"], d["rep"])
        if key not in by_rep:
            order.append(key)
        by_rep[key] = d  # last write wins: a retry supersedes an earlier infra failure

    per_strategy = {}
    for key in order:
        per_strategy.setdefault(key[0], []).append(by_rep[key])

    report = {
        "_method": (
            "For each (strategy, rep), the last record in the raw JSONL wins "
            "(a retry after a real infra error supersedes that error, including "
            "one caused by a real etcd timeout crash mid-run, "
            "resumed rather than restarted). Raw file is untouched."
        ),
        "_source": f"results/scheduling/{args.raw}",
        "strategies": {},
    }
    for s, trials in per_strategy.items():
        n = len(trials)
        n_infra_errors_superseded = sum(
            1 for d in lines if d["strategy"] == s and d.get("status") == "error"
        )
        detected = sum(1 for t in trials if t.get("detected"))
        tau_num = sum(1 for t in trials if t.get("tau_compliant") is True)
        tau_den = sum(1 for t in trials if t.get("tau_compliant") is not None)
        deltas = [t["delta_rec_s"] for t in trials if t.get("delta_rec_s") is not None]
        excess = [t["excess_over_tau_s"] for t in trials if t.get("excess_over_tau_s") is not None]
        report["strategies"][s] = {
            "n_trials": n,
            "n_infra_errors_superseded_by_retry": n_infra_errors_superseded,
            "detected": f"{detected}/{n}",
            "tau_compliant": f"{tau_num}/{tau_den}" if tau_den else "n/a",
            "median_delta_rec_s": round(statistics.median(deltas), 2) if deltas else None,
            "mean_excess_over_tau_s": round(statistics.mean(excess), 3) if excess else None,
        }

    out_path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))

    if args.out_flat:
        flat_path = SCHED_DIR / args.out_flat
        with flat_path.open("w") as f:
            for key in order:
                f.write(json.dumps(by_rep[key]) + "\n")
        print(f"wrote {sum(1 for _ in order)} deduplicated trial records to {flat_path}")


if __name__ == "__main__":
    main()
