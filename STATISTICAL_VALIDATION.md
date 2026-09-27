# STATISTICAL_VALIDATION.md

This file records the final campaign's quantitative validation scope.

## Automated Checks

- `scripts/verify_result_statistics.py` checks the v4 summary, E1/E2 intervals
  and three historical evidence-plane comparisons against raw observations.
- `scripts/validate_final_campaign.py` checks the final campaign sample sizes,
  postconditions, matched query-rate budgets, scalability matrix shape, H1
  traceability and experimental-statistics checks. No article files are required.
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

## Supplementary v5 scope

`validate_termination_campaign.py` verifies 90 retained rows, input hashes,
derived intervals and the refreshed summary. It explicitly reports the two
known UTC stability discrepancies rather than silently ignoring them. Its PASS
means archival consistency with disclosed limits, not a retrospective claim
that every stability window or the original interleaved design was fulfilled.
Pairwise v5 tests are exploratory and retain raw, unadjusted p-values; the
corrected default was collected after the other profiles. See the campaign
README and retained-dataset provenance before interpreting comparisons.
