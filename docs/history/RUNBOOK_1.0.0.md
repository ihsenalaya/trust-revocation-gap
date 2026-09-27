# RUNBOOK.md — Reproducing this project from scratch

This is the real sequence used to produce every result in this repository, in the order it needs to happen, written for a third party with none of this session's context. Every tool version below is the one actually used this mission (`CAPABILITIES.md`); a different version may behave differently and any divergence should be logged the same way this mission's own `FAILURES.md` logs one.

## 0. Prerequisites

- Linux (this mission ran on WSL2 Ubuntu 22.04.5). No root/sudo is assumed anywhere below — every install here is user-space, matching this project's own environment (`CAPABILITIES.md` §5).
- Go 1.25+, Docker (with a running daemon), `kind` v0.31+, `kubectl`, `helm`, `git`, `python3` with `numpy`/`scipy`/`matplotlib`.
- `cosign`, `crane`, `syft`, `grype`, `trivy` — if missing, install to `~/.local/bin` (no sudo needed; see `FAILURES.md` F-2026-08-08-0x for exact install commands used this mission).
- `gh` CLI, authenticated (`gh auth login`), if you intend to trigger `.github/workflows/reproducibility.yml`.
- **Memory**: this mission ran on a resource-constrained shared machine and crashed repeatedly under real experimental load (`FAILURES.md` F-2026-08-09-10). If running under WSL2, set a real memory cap in `%UserProfile%\.wslconfig` (`[wsl2]` / `memory=10GB` / `swap=4GB` or your own machine's equivalent) before starting; even so, avoid running more than one resource-intensive operation (a bulk scan, a baseline install, an experiment launch) at the same real-world moment.

## 1. Cluster setup

```bash
kind create cluster --name kind-trustgap
kubectl config use-context kind-trustgap
cd operator
make manifests generate  # regenerates CRD/RBAC from the Go type annotations
kubectl apply -k config/crd
docker build -t trustgap-operator:phase1 .   # NOTE: must match config/manager/kustomization.yaml's
                                              # newName/newTag exactly - a real bug this mission hit
                                              # (FAILURES.md F-2026-08-09-09) was building under a
                                              # different tag and silently deploying stale code for
                                              # hours. Always confirm after deploy:
                                              #   kubectl -n operator-system get pod \
                                              #     -o jsonpath='{.items[0].status.containerStatuses[0].imageID}'
                                              #   docker images trustgap-operator:phase1 --format '{{.ID}}'
                                              # and check the two IDs actually match.
kind load docker-image trustgap-operator:phase1 --name kind-trustgap
kubectl apply -k config/default
```

## 2. Phase 1 — unit tests and property checks

```bash
cd operator
go build ./...
go test ./...
```

## 3. Phase 2 — propagation measurement (do not skip; never sacrifice this phase)

```bash
python3 scripts/phase2/collect_corpus.py
python3 scripts/phase2/resolve_corpus_digests.py
python3 scripts/phase2/collect_rekor_stats.py
python3 scripts/phase2/scan_vulnerabilities.py       # long-running (hours); idempotent/resumable -
                                                       # safe to Ctrl-C and rerun, it skips
                                                       # already-scanned images
python3 scripts/phase2/collect_vuln_timestamps.py     # ONLY run main() fresh on a truly first pass -
                                                       # it re-samples a NEW random 300-CVE set each
                                                       # time it runs to completion. To rebuild just
                                                       # the corpus-wide tally after new grype scans
                                                       # land without disturbing an already-collected
                                                       # sample, call collect_distinct_vulns() directly
                                                       # (see FAILURES.md's Phase 2 finalization entry
                                                       # for the exact snippet used).
python3 scripts/phase2/analyze_propagation.py
```

## 4. Phase 3 — fault bench

```bash
cd operator
go run ./cmd/bench run-all   # exercises F01-F19 live against kind-trustgap, writes bench/traces/*.json
for f in ../bench/traces/*.json; do go run ./cmd/bench replay "$f"; done  # must all print REPLAY OK
```

## 5. Phase 4 — scheduling and baselines

```bash
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo add aqua https://aquasecurity.github.io/helm-charts/
helm repo add sigstore https://sigstore.github.io/helm-charts
helm install kyverno kyverno/kyverno -n kyverno --create-namespace --wait
helm install trivy-operator aqua/trivy-operator -n trivy-system --create-namespace \
  --set operator.scanJobsConcurrentLimit=2 --wait   # NOTE: the chart default (10) caused a real
                                                      # burst-load crash this mission; keep it low.
helm install policy-controller sigstore/policy-controller -n policy-controller-system --create-namespace --wait

python3 scripts/phase4/run_scheduler_experiment.py --n 10
# baseline measurements (Kyverno Delta_rec, Trivy time-to-first-report, Sigstore PC non-reaction)
# were driven by short, ad hoc scratchpad scripts documented verbatim in conformite/CONFORMITE-P4.md;
# they are not separately packaged as a single reusable script in this repository.

# Clean up before Phase 5/6 - Kyverno's webhook was found to intermittently block unrelated cluster
# operations under this session's load (FAILURES.md); uninstall once its own measurements are done:
helm uninstall kyverno -n kyverno
```

## 6. Phase 5 — enforcement Pareto front

```bash
python3 scripts/phase5/run_enforcement_experiment.py --modes revoked critical_vuln --n 5
python3 scripts/phase5/run_enforcement_experiment.py --modes transient_blip --n 5
```

## 7. Phase 6 — scalability

```bash
python3 scripts/phase6/run_scalability_experiment.py --rate-sweep --n-sweep --n 10
python3 scripts/phase6/run_scalability_experiment.py --rate-sweep --n 10 --strategy NaiveRecheckAll
python3 scripts/phase6/run_scalability_experiment.py --rate-sweep --n 10 --strategy Adaptive

# To reproduce the concurrency-fix demonstration specifically:
#   1. kubectl -n operator-system patch deployment operator-controller-manager --type=json \
#        -p='[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--max-concurrent-reconciles=4"}]'
#   2. re-run the N=30, tau=5s configuration (see conformite/CONFORMITE-P6.md for the exact
#      one-off Python invocation used, since this specific comparison run was not wrapped in
#      the CLI's own flag set)
#   3. revert: remove that args entry to restore worker count 1, matching every other measurement.
```

## 8. Phase 7 — analysis, figures, tables

```bash
python3 scripts/phase7/analyze_and_plot.py
python3 scripts/phase7/make_figures.py
```

## 9. Traceability

```bash
python3 scripts/build_manifest.py
python3 scripts/verify_traceability.py   # must exit 0 before any delivery
```

## 10. Phase 8 — paper

```bash
# LaTeX toolchain (user-space, no sudo - this mission had none available):
curl -sL "https://yihui.org/tinytex/install-bin-unix.sh" | sh
export PATH="$HOME/.TinyTeX/bin/x86_64-linux:$PATH"
tlmgr install elsarticle natbib booktabs hyperref geometry amsmath caption cite colortbl \
  elsarticle lineno multirow setspace subfig etoolbox

cd paper
pdflatex -interaction=nonstopmode main.tex
bibtex main
pdflatex -interaction=nonstopmode main.tex
pdflatex -interaction=nonstopmode main.tex   # twice more to settle all cross-references
```

## 11. GitHub Actions

```bash
git push origin main   # workflow-dispatch requires the workflow file to exist on the remote first
gh workflow run reproducibility.yml
gh run watch
gh run download <run-id>
```

## Known real hazards, so a third party isn't surprised by them

- **WSL2 VM instability under real experimental load** (`FAILURES.md` F-2026-08-09-10): multiple real crashes this mission correlated with burst pod scheduling (e.g. Trivy Operator's default 10-concurrent-scan-job burst). Keep concurrent resource-intensive operations to one at a time.
- **kind's default CNI (`kindnet`) does not reliably enforce `NetworkPolicy`** in the way this mission first assumed (`FAILURES.md` F-2026-08-09-09) — do not build a fault-injection mechanism on top of a real `NetworkPolicy` partition of the operator's own pod without first confirming, live, that egress is actually blocked and that the blast radius does not also cut off API-server access.
- **Kubernetes ConfigMap keys reject URL-shaped strings** — any identity/builder/package registry keyed by a raw string must hash the key first (`collector.IdentityKey`, sha256 hex).
