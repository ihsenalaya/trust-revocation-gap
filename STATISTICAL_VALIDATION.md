# STATISTICAL_VALIDATION.md

This file records the final campaign's quantitative validation scope.

## Automated Checks

- `scripts/verify_table_numbers.py` recomputes manuscript table literals from
  `results/phase7/statistical_analysis.json` and related raw result files.
- `scripts/validate_q1_final.py` checks the final campaign sample sizes,
  postconditions, matched query-rate budgets, scalability matrix shape, H1
  traceability, claim-language constraints, and PDF build.
- `scripts/summarize_trg_v4_final.py` generates
  `results/campaigns/trg-v4-final/final_summary.json` from raw JSONL files.

## Final Campaign Statistics

- E1 and E2 use medians over 30 successful trials each and require a hard
  zero-running-revoked-digest postcondition.
- E3 uses 30 successful trials and validates stable behavior by probe streaks,
  not by NetworkPolicy creation alone.
- E4 uses 30 successful trials per scheduler/budget cell. The reported budgets
  are matched by actual measured calls/minute, with 0.0% mismatch in both
  budgets.
- E5 uses 10 repetitions per worker/resource cell across 16 cells. Phase totals
  are checked row-by-row as `T_queue + T_collector + T_verification + T_status`.
