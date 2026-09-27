# Experimental result-to-evidence matrix

Applies to the experimental artifacts in release 1.0.2. The primary controlled
campaign is `trg-v4-final`; RQ1 uses the separate retrospective/live study.
Historical research notes remain under `docs/history/` for provenance.
The article is maintained separately and is not part of this release.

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

`verify_result_statistics.py` recomputes the primary summary, E1/E2 intervals
and historical comparisons from raw inputs; `validate_final_campaign.py`
checks sample accounting and endpoint records.
`validate_termination_campaign.py` checks supplementary archival consistency
and disclosures, not experimental validity. `RESULT_TRACEABILITY.md` maps
the current release files and checks.

Passing these checks does not constitute independent replication or peer
review. Preliminary studies remain archived and are not substituted for the
primary experimental campaign.
