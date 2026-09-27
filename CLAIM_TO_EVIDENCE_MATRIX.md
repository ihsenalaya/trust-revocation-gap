# Current manuscript claim-to-evidence matrix

Applies to `paper/main.tex` in release 1.0.1. The main controlled campaign is
`trg-v4-final`; RQ1 uses the separate retrospective/live study. Earlier draft
claims are retained in `docs/history/CLAIM_TO_EVIDENCE_MATRIX_1.0.0.md` for
historical context and must not be read as current manuscript claims.

| Claim | Evidence | Scope and conclusion |
|---|---|---|
| RQ1: some sampled evidence-plane intervals are larger than the measured historical live path | `data/raw/rekor/fulcio_rekor_samples.json`, `data/raw/{osv,nvd,ghsa}/`, `results/enforcement/enforcement_trials.jsonl` | Operational comparison only. Rekor and GHSA comparisons significant; NVD comparison not significant. No universal dominance claim. |
| Fulcio validity is credential context | `data/raw/rekor/fulcio_rekor_samples.json` | Excluded as propagation evidence. |
| RQ2: median end-to-end TRG 37.89 s, about 90.3% after the state transition | `results/phase10/e2e_trials_trg-v4-final.jsonl` | 30 trials; digest-based API endpoint, default workload termination. Per-trial ratios, not ratio of medians. |
| RQ3: eviction reaches its configured endpoint in 30/30 trials, median 33.85 s | `results/enforcement/eviction_trials_trg-v4-final.jsonl` | Zero Running workload Pods using the revoked digest; includes termination and API observation overhead. |
| RQ3: quarantine reaches its stable network endpoint in 30/30 trials, median 14.44 s | `results/enforcement/quarantine_stable_trials_trg-v4-final.jsonl` | Five pre-successes and five post-failures on the tested path. Does not establish isolation of every path. |
| RQ4: no significant detection-latency difference at matched measured query rates | `results/scheduling/matched_budget_scheduler_trg-v4-final.jsonl` | 30 trials per scheduler/budget cell, rates 5.00/8.33 calls per minute. Raw p=0.105/0.610; non-significance is not equivalence. |
| RQ5: increasing concurrency reduces queueing, with diminishing gains | `results/scalability/scalability_matrix_trg-v4-final.jsonl` | 160 trials, 16 cells, 10 repetitions each. Results apply to the tested local cluster and loads. |
| Signed controlled evidence is retrievable and verifiable | `scripts/phase10/evidence_source.py`, `operator/internal/collector/controlledevidence.go`, `scripts/phase10/test_evidence_source.py` | Test exercises real local HTTP, signatures, version changes, tamper rejection and faults; does not validate upstream real-world evidence semantics. |
| Supplemental termination-profile observations | Three retained `results/phase10/e2e_trials_trg-v5-termination*.jsonl` files | Exploratory only. Corrected default was collected later; API/runtime endpoints differ; two UTC stability windows remain unresolved. Not pooled with v4. |

`verify_table_numbers.py` recomputes the five numerical result tables and the
abstract from their raw inputs; `validate_final_campaign.py` checks primary
sample accounting and endpoint records. `validate_termination_campaign.py`
checks supplementary archival consistency and disclosures, not experimental
validity. `RESULT_TRACEABILITY.md` maps the current release files and checks.

Novelty arguments, threat-model assumptions and model claims require substantive
review; passing these numerical checks does not validate those arguments. The
preliminary unmatched scheduler and earlier weaker eviction endpoints remain
archived but are not substituted for the final manuscript experiments.
