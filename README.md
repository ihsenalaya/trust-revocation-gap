# Trust Revocation Gap (TRG)

Reference implementation and experimental artifacts for **"From Trust Decay
to Enforcement: Measuring the Trust Revocation Gap in Kubernetes Software
Supply Chains"**.

Software supply-chain controls (Sigstore, in-toto, SLSA, TUF) establish
artifact trust at build, signing, or admission time, but that trust can
change after deployment — identity revocation, vulnerability disclosure,
policy change, or stale evidence. We define the **Trust Revocation Gap
(TRG)** as the elapsed time from a post-deployment trust-state change to a
machine-verifiable security consequence on a running Kubernetes workload,
and decompose it into evidence publication, propagation, observation,
reconciliation/decision, and effective-enforcement intervals. This
repository contains the Kubernetes operator that implements the model,
the controlled experiments used to measure TRG, and the raw/processed
results and manuscript behind the paper.

## Repository layout

| Path | Contents |
|---|---|
| `paper/` | Manuscript source (`main.tex`, `refs.bib`, figures) |
| `model/` | Formal TRG decomposition and scheduling model |
| `literature/` | Literature review protocol, matrix, gap analysis, novelty traceability |
| `operator/` | Kubernetes operator (Go/Kubebuilder) implementing signed-evidence trust appraisal, staleness budgets, and enforcement (eviction/quarantine) |
| `bench/` | Kind cluster config and fault-injection traces used by the experiments |
| `scripts/` | Experiment drivers (phase2–phase10: propagation, scheduling, enforcement, scalability, end-to-end) and result-verification scripts |
| `data/raw/` | Raw inputs collected from external sources (e.g. Rekor, vulnerability feeds) |
| `results/` | Raw and processed experiment outputs, figures, and the final campaign (`results/campaigns/trg-v4-final/`) |
| `RUNBOOK.md` | Full from-scratch reproduction procedure |
| `REPRODUCIBILITY.md` | Exact commands used to produce the final campaign |
| `CLAIM_TO_EVIDENCE_MATRIX.md` | Maps each manuscript claim to the script/data that generated it |
| `RESULT_TRACEABILITY.md` | Traceability of reported numbers to result files |
| `STATISTICAL_VALIDATION.md` | Statistical tests and validation notes |
| `LIMITATIONS.md` | Known limitations and threats to validity |

## Archival release

Version 1.0.1 preserves the manuscript's `trg-v4-final` results and adds the
September termination campaign as an explicitly qualified supplement. Start
with [RELEASE_NOTES.md](RELEASE_NOTES.md) for scope and
[REPRODUCIBILITY.md](REPRODUCIBILITY.md) for verification. Historical contaminated
and superseded outputs are preserved for provenance and are not primary results.

## Reproducing the results

See `RUNBOOK.md` for the full from-scratch procedure (cluster setup,
tooling, operator build/deploy) and `REPRODUCIBILITY.md` for the exact
commands that produced the final campaign (`trg-v4-final`). Verification
scripts (`scripts/build_manifest.py`, `scripts/verify_traceability.py`,
`scripts/verify_table_numbers.py`) check that reported manuscript numbers
match the committed result files.

## Operator

The operator (`operator/`) is a Kubebuilder-based Kubernetes controller
that appraises signed external trust evidence against a workload's
`ArtifactTrustAssessment`, applies explicit staleness budgets, and enforces
eviction/quarantine postconditions. See `operator/README.md` for build and
test instructions.

## Citing

If you use this repository, please cite it — see [CITATION.cff](CITATION.cff)
for the software citation and the preferred citation for the accompanying
paper.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
