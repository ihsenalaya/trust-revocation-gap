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

The current abstract's `30` end-to-end trials, `37.89` s median TRG and
approximately `90` percent enforcement share are recomputed from
`results/phase10/e2e_trials_trg-v4-final.jsonl`. The per-trial share is
`delta_state_to_effective_s / delta_t0_to_effective_s`; its median is about
0.903 (90.3%). Historical scheduler counts 20/30 and 10/30 belong to the
preliminary unmatched study and are not current abstract claims.

RQ1 uses the retrospective raw source records and the historical
`results/enforcement/enforcement_trials.jsonl` comparison, not the later v4
end-to-end distribution. `scripts/verify_table_numbers.py` recomputes all five
numerical result tables (H1, E1, enforcement, matched scheduling, scalability)
and the abstract from their corresponding raw observations.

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

Run `scripts/validate_final_campaign.py` for exact sample accounting,
postconditions, matched-budget and scalability checks, current traceability
and manuscript numbers. Run `scripts/verify_traceability.py` separately to
check the result-file inventory and SHA-256 hashes. PDF compilation is a
separate `latexmk` step, not a condition silently implied by either script.

## Supplementary termination campaign

The retained raw files are `results/phase10/e2e_trials_trg-v5-termination.jsonl`,
`results/phase10/e2e_trials_trg-v5-termination_grace0.jsonl`, and
`results/phase10/e2e_trials_trg-v5-termination_sigterm.jsonl` (30 records each).
`results/campaigns/trg-v5-termination/termination_analysis.json` is their current
derived summary. `results/campaigns/trg-v5-termination/retained_dataset_provenance.json`
records frozen input hashes, the blocked default rerun and two UTC stability
discrepancies. These data are exploratory supplementary material; manuscript
v4 figures and claims are not replaced. The contaminated backup and superseded
summary remain explicitly identified as historical records.
