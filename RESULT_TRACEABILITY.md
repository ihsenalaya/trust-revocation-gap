# RESULT_TRACEABILITY.md

Active final campaign: `trg-v4-final`.

## H1 Traceability

| Field | Entry |
|---|---|
| Hypothesis | H1 states that at least one measured external evidence-plane component has a larger characteristic latency than the Kubernetes reconciliation-and-enforcement path under the evaluated conditions. |
| Operational variables | Rekor certificate-to-log integration interval, NVD-OSV publication lag, GHSA-OSV publication lag, and live Kubernetes `Delta_rec + Delta_enf` measurements. |
| Excluded variable | Fulcio certificate validity is treated as `W_credential`, not `Delta_prop`. |
| Dataset | `results/phase7/statistical_analysis.json`, `results/propagation/propagation_distributions.json`, `data/raw/rekor/`, `data/raw/osv/`, `data/raw/nvd/`, `data/raw/ghsa/`. |
| Statistical test | Mann-Whitney U on each operational variable against the relevant live Kubernetes path. |
| Effect size | Cliff's delta, with magnitude labels recorded in `results/phase7/statistical_analysis.json`. |
| Result | GHSA-OSV supports the larger-latency claim; Rekor certificate-to-log is larger but under one order of magnitude; NVD-OSV is not significant. |
| Conclusion | H1 is supported only as operationalized, not as a universal dominance claim. |

The abstract numbers `944`, `274`, `20/30`, and `10/30` trace respectively to
`results/propagation/propagation_distributions.json` and
`results/scheduling/scheduler_comparison_deduped_n30.json`.

## Final Campaign Files

| Gate | File | Result |
|---|---|---|
| E1 | `results/phase10/e2e_trials_trg-v4-final.jsonl` | 30/30 ok; all successful rows end at zero Running Pods using the revoked digest. |
| E2 | `results/enforcement/eviction_trials_trg-v4-final.jsonl` | 30/30 ok; digest-based eviction postcondition confirmed. |
| E3 | `results/enforcement/quarantine_stable_trials_trg-v4-final.jsonl` | 30/30 ok; min pre-success streak 5; min post-failure streak 5; `t_effective=t_stable_block`. |
| E4 | `results/scheduling/matched_budget_scheduler_trg-v4-final.jsonl` | 120/120 ok; budgets 6.0 and 12.0; actual rates 5.0 and 8.33 calls/min; mismatch 0.0%. |
| E5 | `results/scalability/scalability_matrix_trg-v4-final.jsonl` | 160/160 ok; workers 1,2,4,8; resources 10,20,40,80; 10 reps per cell; no missing phase fields. |
| Summary | `results/campaigns/trg-v4-final/final_summary.json` | Derived medians/counts generated from the raw JSONL files. |
| Metadata | `results/campaigns/trg-v4-final/campaign_metadata.json` | Cluster/operator/campaign provenance and preserved prior raw files. |

## Reproducibility Gates

The hard acceptance gate is `scripts/validate_q1_final.py`. It only reports
PASS when the campaign files above satisfy the required sample sizes,
postconditions, matched-budget checks, scalability matrix, traceability,
terminology checks, table-number checks, and PDF build.
