# TRACEABILITY.md

Every quantitative claim in `paper/main.tex`, mapped to the `results/` file (and, transitively, the script and raw data) that produced it. Every path below is a real entry in `results/MANIFEST.json`; `scripts/verify_traceability.py` checks this file against that manifest automatically.

## Abstract / Section 4 (TRG) / Section 6 (Measurement study)

| Claim | Manifest entry |
|---|---|
| "944 real Rekor/Fulcio transparency-log samples", 94.4% hit rate, Fulcio validity median 600s, Rekor inclusion median 18s / P95 359.85s / P99 525.57s | `results/propagation/propagation_distributions.json` |
| "274 real per-CVE multi-source timestamp records" (NVD-OSV n=274, GHSA-OSV n=155 post-exclusion, 36% 2022-05 backfill) | `results/propagation/propagation_distributions.json` |
| H1 table: orders of magnitude (0.73/2.25/1.27/2.30), Mann-Whitney p-values, Cliff's δ, magnitudes | `results/phase7/statistical_analysis.json` (key `H1_delta_pub_prop_vs_delta_rec_enf`) |
| "0.7 to 2.3 orders of magnitude" (abstract) | same as above, min/max of the four `orders_of_magnitude` values |
| Corpus: 274 images, sampling method, biases | `results/propagation/CORPUS_METHODOLOGY.md` |

## Section 7 (Reconciliation under staleness budgets)

| Claim | Manifest entry |
|---|---|
| Scheduler comparison table (Δ_rec medians, detection counts, τ-compliance, N=10/scheduler) | `results/scheduling/scheduler_comparison.jsonl` |
| Kruskal-Wallis H=33.08, p=3.09e-7; pairwise BH-corrected p-values | `results/phase7/statistical_analysis.json` (key `H4_adjacent_scheduler_comparison_delta_rec`) |
| EventDriven 0/10 detected, 0 external calls | `results/scheduling/scheduler_comparison.jsonl` (filter `strategy=="EventDriven"`) |
| Kyverno Δ_rec=10.37s (N=5), 15-minute default resyncPeriod | `results/phase4_baselines/kyverno_delta_rec.jsonl`, `results/phase4_baselines/baselines_summary.json` |
| Trivy Operator time-to-first-report 1.85-89.91s (N=3), no CronJob for VulnerabilityReports | `results/phase4_baselines/trivy_time_to_first_report.jsonl`, `results/phase4_baselines/baselines_summary.json` |
| Sigstore Policy Controller: resourceVersion unchanged over 30s, zero events | `results/phase4_baselines/baselines_summary.json` |
| Figure 3 (cost vs τ, by scheduler) | `results/scalability/scalability_trials.jsonl` (configs `rate-tau*-n10[-naiverecheckall|-adaptive]`) |

## Section 8 (Enforcement trade-offs)

| Claim | Manifest entry |
|---|---|
| H2: Kruskal-Wallis p=0.348 (revoked), p=0.858 (critical_vuln) | `results/phase7/statistical_analysis.json` (keys `H2_strategy_comparison_revoked`/`_critical_vuln`) |
| evict mean 7.81s vs ~3s others (revoked detection) | `results/enforcement/enforcement_trials.jsonl` (filter `fault_mode=="revoked"`) |
| Figure 4 (Pareto front) | `results/enforcement/enforcement_trials.jsonl` (fault_mode in `revoked`, `transient_blip`) |
| Figure 5 (monotone vs non-monotone appraisal), 5 real logged failures | `results/phase7/h3_monotonicity_illustration.json` |
| H3: 24/25 left TRUSTED and recovered, 1/25 stayed TRUSTED | `results/enforcement/enforcement_trials.jsonl` (filter `fault_mode=="transient_blip"`) |
| "18 of 20 trials across four non-audit strategies" fired an aggressive action | `results/enforcement/enforcement_trials.jsonl` (`aggressive_action_fired` field, strategies != audit) |

## Section 9 (Scalability)

| Claim | Manifest entry |
|---|---|
| Rate sweep and N sweep saturation ratios (Figure 6, left) | `results/scalability/scalability_trials.jsonl` (configs `rate-tau*-n10`, `nsweep-n*-tau5`) |
| N=30 real τ-violation (first across all configs) | `results/scalability/scalability_trials.jsonl` (config `nsweep-n30-tau5`, field `tau_violation_rate`) |
| Concurrency fix: 20/30→30/30, 3.2%→23.6%, 0%→0% violations, CPU 37→52m vs 143→336m | `results/scalability/scalability_trials.jsonl` (configs `nsweep-n30-tau5` vs `nsweep-n30-tau5-concurrency4`) |

## Section 10 (Related work) / Table 3

All "real, measured" cells trace to `results/phase4_baselines/baselines_summary.json`; architecture-only ("does not cover") cells are not quantitative claims and carry no manifest entry, per `conformite/CONFORMITE-P7.md` Table 3's tested/inferred distinction.

## Note on scope

Every number in this file traces to a results file with a real SHA-256 hash, timestamp, producing command, and git commit recorded in the manifest, recomputed and checked automatically by `scripts/verify_traceability.py`. This file is written manually (not generated), reflecting the actual references made when `paper/main.tex` was drafted; it must be re-checked by hand if a subsequent edit to `main.tex` adds a new quantitative claim, since the verification script checks that every results-file path mentioned in this file is a real manifest entry, not that every number in the PDF has a corresponding line here.
