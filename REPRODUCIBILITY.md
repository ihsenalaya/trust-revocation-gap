# REPRODUCIBILITY.md

Final campaign id: `trg-v4-final`.

## Environment

The campaign metadata in
`results/campaigns/trg-v4-final/campaign_metadata.json` records the live
cluster (`kind-trustgap`), Kubernetes version, node inventory, CNI, operator
image, and preserved prior result files. The operator was restored to
`--max-concurrent-reconciles=1` after E5.

## Commands

The final campaign was produced with:

- `python3 scripts/phase10/run_digest_postcondition_experiment.py --mode e2e --n 30`
- `python3 scripts/phase10/run_digest_postcondition_experiment.py --mode eviction --n 30`
- `python3 scripts/phase5/run_quarantine_stable_experiment.py --n 30`
- `python3 scripts/phase4/run_matched_budget_scheduler_experiment.py --n 30 --budgets 6.0 12.0`
- `python3 scripts/phase6/run_final_scalability_matrix.py --workers 1 2 4 8 --resources 10 20 40 80 --reps 10 --measure-window-s 10`
- `python3 scripts/summarize_trg_v4_final.py`

Final verification is:

- `python3 scripts/build_manifest.py`
- `python3 scripts/verify_traceability.py`
- `python3 scripts/verify_table_numbers.py`
- `python3 scripts/validate_q1_final.py`
