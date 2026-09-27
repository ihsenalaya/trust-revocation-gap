# Live experiment setup and historical collection

For verification of an existing download, start with `REPRODUCIBILITY.md`:
it needs no live experiment cluster. This runbook describes local setup for
new experiments. The original collection notes are preserved, with their
historical paths and limitations, in `docs/history/RUNBOOK_1.0.0.md`.

The historical v4 environment is recorded in
`results/campaigns/trg-v4-final/campaign_metadata.json`; the later supplementary
v5 environment is recorded separately. Setup commands below have been checked
against the packaged configuration, but no new live campaign was run during
release preparation. Reproduction on another host need not yield identical
latencies.

## Prerequisites

Use Linux (including WSL2), Docker, Go 1.25+, Python 3.10+, kubectl and kind.
Install `requirements-analysis.txt` in a Python virtual environment. Historical
external-source collection additionally uses `cosign`, `crane`, `syft`, `grype`,
`trivy`, and possibly Helm, as documented in the collection scripts. External
services and their current responses can change; archived responses remain
the inputs for verification of the published results.

## Isolated operator tests

From the repository root:

```bash
python3 scripts/setup_envtest.py
(cd operator && go test ./...)
```

## Two-node experiment cluster and operator

These commands create and modify a local Docker-backed cluster named
`trustgap`, whose Kubernetes context is `kind-trustgap`. Use a separate
experimental checkout/output directory to preserve archived measurements.

```bash
kind create cluster --name trustgap --config bench/kind/cluster.yaml --image kindest/node:v1.35.0
docker build -t trustgap-operator:phase1 operator/
kind load docker-image trustgap-operator:phase1 --name trustgap
kubectl --context kind-trustgap apply -k operator/config/default
kubectl --context kind-trustgap -n operator-system rollout status deployment/operator-controller-manager --timeout=120s
```

The image tag matches `operator/config/manager/kustomization.yaml`. Record the
running image ID, Kubernetes/node versions, host configuration and worker
count for every new campaign. A tag alone does not identify immutable code.

## Controlled signed-evidence service

```bash
docker build -t phase10-evidence-source:local scripts/phase10/
kind load docker-image phase10-evidence-source:local --name trustgap
kubectl --context kind-trustgap apply -f scripts/phase10/evidence_source_deploy.yaml
kubectl --context kind-trustgap rollout status deployment/phase10-evidence-source --timeout=120s
trg_public_key=$(kubectl --context kind-trustgap exec deployment/phase10-evidence-source -- python3 -c 'import json,urllib.request; print(json.load(urllib.request.urlopen("http://127.0.0.1:8765/pubkey"))["public_key_b64"])')
kubectl --context kind-trustgap create configmap trustgap-controlled-evidence \
  --from-literal=baseURL=http://phase10-evidence-source.default.svc.cluster.local:8765 \
  --from-literal=trustedPublicKeyB64="$trg_public_key" \
  --dry-run=client -o yaml | kubectl --context kind-trustgap apply -f -
```

The evidence service generates a signing key when its local state is created.
After replacing that state, retrieve and pin the new public key before running
trials. The measurement runner starts its own local port-forward.

## New end-to-end and termination experiments

Choose a new campaign ID so the archived observations are neither skipped nor
appended to:

```bash
python3 scripts/phase10/run_digest_postcondition_experiment.py --mode e2e --n 30 --campaign-id my-new-e2e
python3 scripts/phase10/run_termination_campaign.py --rounds 30 --campaign-id my-new-termination
```

The packaged analyzer and validator deliberately target the archived
`trg-v5-termination` campaign. Analysis of a new campaign requires explicitly
selecting its paths and recording its own provenance; do not silently replace
archived files. Do not overlap runs that share the same artifact, workload
names, evidence source or port-forward port.

For the other primary studies, `REPRODUCIBILITY.md` lists the historical v4
commands. Inspect each script's `--help`, prerequisites and output behavior
before starting a new collection. Fault-bench `replay` is read-only; `record`
is a live operation that writes traces. The valid interface is
`go run ./cmd/bench record <scenarioID>` or `replay <traceFile>` from `operator/`.

## Operational limitations

The archived setup uses kindnet. NetworkPolicy existence alone does not prove
network blocking: quarantine results depend on the measured probe path and
must be interpreted with the controller's actual enforcement adapter. Keep
resource-intensive scans separate from timing campaigns, especially on WSL2.
Document any restart, failed trial, change of host or operator image, and
rerun order. The v5 supplement illustrates why old terminating Pods, API
absence and container-runtime exit require separate treatment.
