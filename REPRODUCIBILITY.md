# Reproducibility

The manuscript uses `trg-v4-final` (11 August 2026). The September
`trg-v5-termination` campaign is an exploratory supplement, with a corrected
`default` rerun and disclosed measurement limits. It does not replace or pool
with the manuscript's observations. See `results/campaigns/trg-v5-termination/README.md`.

## Verify the archive without a live cluster

Use Python 3.10+ and install the pinned analysis dependencies in a virtual environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-analysis.txt
.venv/bin/python scripts/verify_traceability.py
.venv/bin/python scripts/verify_table_numbers.py
.venv/bin/python scripts/validate_final_campaign.py
.venv/bin/python scripts/summarize_trg_v4_final.py --check
.venv/bin/python scripts/validate_termination_campaign.py
.venv/bin/python scripts/phase10/analyze_termination_campaign.py --check
```

These commands are read-only. They verify preserved observations, not a new
execution of the Kubernetes experiments. The manuscript check recomputes the
five numerical result tables and abstract from raw files, with tolerance equal
to half the last displayed decimal place. It does not claim to verify every
sentence or validate the scientific model.

## Operator and evidence-source tests

Use Go 1.25+ and the Python dependencies above. The controller tests require local Kubernetes envtest
binaries; installation downloads the official Kubernetes 1.29.0 test assets
and checks their published SHA-512. The tests start an isolated local control
plane and do not use the experiment cluster.

```bash
python3 scripts/setup_envtest.py
(cd operator && go test ./...)
(cd operator && go build -o bin/trg-bench ./cmd/bench)
(cd operator && for trace in ../bench/traces/*.json; do bin/trg-bench replay "$trace" || exit 1; done)
python3 scripts/phase10/test_evidence_source.py
```

Dependency installation needs network access. Once dependencies and test
assets are installed, the verification, replay and isolated tests run locally.

## Build the manuscript

Install a TeX Live distribution with `elsarticle`, `natbib`, `booktabs`,
`tabularx`, `multirow`, `microtype`, `enumitem`, `caption`, `pgf` and `latexmk`.
The compiled manuscript is included as `paper/main.pdf`.

```bash
latexmk -pdf -interaction=nonstopmode -halt-on-error -cd paper/main.tex
```

## Historical live experiment commands

`RUNBOOK.md` describes the live environment and collection stages. The v4
metadata in `results/campaigns/trg-v4-final/campaign_metadata.json` records the
historical cluster, operator image and host. These commands produced v4:

```bash
python3 scripts/phase10/run_digest_postcondition_experiment.py --mode e2e --n 30
python3 scripts/phase10/run_digest_postcondition_experiment.py --mode eviction --n 30
python3 scripts/phase5/run_quarantine_stable_experiment.py --n 30
python3 scripts/phase4/run_matched_budget_scheduler_experiment.py --n 30 --budgets 6.0 12.0
python3 scripts/phase6/run_final_scalability_matrix.py --workers 1 2 4 8 --resources 10 20 40 80 --reps 10 --measure-window-s 10
```

They mutate a running cluster and resume existing result files. Run new
experiments in a separate checkout/output location, keeping the archived
observations intact. The current E1/E2 runner includes the later termination
instrumentation and baseline correction; it is not byte-identical to the
historical v4 runner. The repository history preserves that earlier code.

## Regenerate derived artifacts after an intentional change

```bash
python3 scripts/summarize_trg_v4_final.py
python3 scripts/phase10/analyze_termination_campaign.py
python3 scripts/build_manifest.py
```

Do not regenerate the manifest before checking an untouched download: doing
so would replace the archived checksums. Regeneration is a maintenance step,
followed by the verification commands above.

## Prepare the Zenodo upload

```bash
python3 scripts/build_zenodo_archive.py
```

This builds a versioned ZIP and SHA-256 sidecar in `dist/`, including the
working-tree release changes and an internal per-file checksum inventory.
It does not commit, tag, push, create a GitHub release or publish to Zenodo.
See `RELEASE_NOTES.md` for the release scope and publication instructions.
