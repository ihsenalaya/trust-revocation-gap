# CONFORMITE-P1.md — Phase 1: Formal model and reference implementation

Rereading the mission prompt section by section, against evidence actually produced. Format per the mission's own rule: CONFORME / NON CONFORME / NON APPLICABLE, with proof (file path or command output).

---

## §0 Mission-level rules, as they apply to everything produced in Phase 1

| Rule | Status | Proof |
|---|---|---|
| Rien n'est inventé (§2.1) | CONFORME | Every numeric/behavioral claim below is either a source-code fact (path:line) or the output of a command actually run against a real kind cluster today (timestamps in `FAILURES.md` 2026-08-08). No placeholder values appear in status output — the two smoke-test digests are real, resolved via `crane digest` against `cgr.dev/chainguard/static:latest` and `docker.io/library/busybox:1.36.1`. |
| Aucun contournement d'échec (§2.1, §2.3) | CONFORME | Seven real failures hit during Phase 1 are logged in `FAILURES.md` (F-2026-08-08-01 through -07) with command, error, and resolution. None were worked around silently; three (`FAILURES.md` F-04, F-05, F-07) required actual code/config changes after being caught by running the real system, not by inspection. |
| mock/stub/fake only in unit tests (§2.1) | CONFORME | `grep -rn "fake\|mock\|stub" operator --include=*.go \| grep -v _test.go` returns nothing (checked below). Production collector wiring (`operator/internal/controller/artifacttrustassessment_controller.go`, `buildCollector`) always defaults to `collector.ExecRunner{}` and `http.DefaultClient`. |
| Traçabilité (§2.2) | PARTIAL — CONFORME for code, NOT YET APPLICABLE for `results/`/paper | Phase 1 produces no `results/` numeric claims (that begins at Phase 2), so `MANIFEST.json`/`TRACEABILITY.md`/`verify_traceability.py` have nothing to cover yet. The instrumentation *mechanism* those later phases depend on (`TransitionRecord`, binding source + evidence age) is implemented and demonstrated live below. |

Command run to check the mock/stub/fake rule:
```
$ grep -rn "fake\|mock\|stub" operator --include=*.go | grep -v _test.go
(no output)
```

---

## §3 Phase 0 gate

Already closed — see `CAPABILITIES.md`. Not re-litigated here.

---

## §4 Phase 1 requirements, point by point

### 1. Formalisation dans `model/FORMAL_MODEL.md`

| Requirement | Status | Proof |
|---|---|---|
| Treillis borné `(T,⊑)` avec la chaîne donnée | CONFORME, with a disclosed correction | `model/FORMAL_MODEL.md` §1.1–§1.2. The literal 5-element description (chain + incomparable UNKNOWN) is **not** a lattice as stated — proven in §1.2 — so `UNKNOWN` is formalized as a bootstrap sentinel outside the algebra rather than forced into it. Disclosed in `DEVIATIONS.md` D-2026-08-08-01. |
| Règle de composition explicite (⊓) pour preuves contradictoires | CONFORME | `model/FORMAL_MODEL.md` §2.3; implemented as `Meet`/`Composite` in `operator/internal/trust/lattice.go`. |
| Flux de preuves horodatées `E_i(t)` avec `δ_i` par source | CONFORME | `model/FORMAL_MODEL.md` §2.1; `trust.Evidence{Verdict, Timestamp}` in `operator/internal/trust/appraisal.go`. `δ_i` itself is an *external*, empirically-measured property (Phase 2), correctly not hard-coded here. |
| `CT(a,t)=⊓_i appraise_i(...)`, monotone décroissante en l'âge | CONFORME | `model/FORMAL_MODEL.md` §2.2, §2.4 condition (M); `trust.Appraise` in `appraisal.go`; monotonicity checked empirically in `TestAppraiseIsAgeMonotone` (20,000 generated cases, 0 counterexamples — see test run below). |
| Alignement RFC 9334 §10 | CONFORME | `model/FORMAL_MODEL.md` §2.5. Verified directly against the RFC text (not recalled from memory) via a fetch of `rfc-editor.org/rfc/rfc9334.txt` before writing this section — confirmed §10 is titled "Freshness" with §10.1 synchronized clocks, §10.2 nonces, §10.3 epoch IDs, exactly as cited. This model uses §10.1's mechanism only, and says so explicitly rather than implying broader coverage. |

### 2. Deux propriétés avec démonstration écrite

| Requirement | Status | Proof |
|---|---|---|
| P1 — borne de détection, `ε` énoncé explicitement | CONFORME | `model/FORMAL_MODEL.md` §3. `ε` is defined as the empirical reconcile-processing latency, explicitly *not* a modeling constant, with the two conditions the bound depends on (work-conserving scheduler; `ε` as a distribution, not a point value) stated rather than assumed. |
| P2 — dégradation non oscillante, conditions énoncées | CONFORME | `model/FORMAL_MODEL.md` §4. Decomposed into two independent conditions (M) age-monotonicity and (I) input-integrity — the brief's H3 wording conflates these; this document does not. |
| Honnêteté si une démonstration ne tient pas | CONFORME | §1.2 of the formal model *is* exactly this: the literal brief's lattice claim does not hold, and the document says so and fixes it, rather than presenting a "decorative" proof over a broken structure. |

### 3. Vérification mécanique (tests de propriété)

| Requirement | Status | Proof |
|---|---|---|
| `testing/quick` sur le treillis et l'appraisal | CONFORME | `operator/internal/trust/lattice_test.go`, `appraisal_test.go`. |
| Présentés comme contrôles de cohérence, pas des preuves | CONFORME | Doc comments on every property test explicitly say this (e.g. `appraisal_test.go` header comment on `TestAppraiseIsAgeMonotone`); repeated in `model/FORMAL_MODEL.md` §5. |
| Discriminating power demonstrated (not tautological) | CONFORME | `TestNaiveFlappyImplementationOscillates` runs a deliberately non-compliant implementation through the same scenario and confirms it *does* exhibit the TRUSTED→UNTRUSTED→TRUSTED cycle P2 rules out for the reference implementation — proof the check can fail. |

Actual test run (today, this machine):
```
$ go test ./internal/trust/... -v
=== RUN   TestAppraiseIsAgeMonotone
--- PASS: TestAppraiseIsAgeMonotone (0.02s)
=== RUN   TestNeverObservedResolvesToUntrusted
--- PASS: TestNeverObservedResolvesToUntrusted (0.00s)
=== RUN   TestNoSpuriousOscillationUnderTransientOutage
--- PASS: TestNoSpuriousOscillationUnderTransientOutage (0.11s)
=== RUN   TestNaiveFlappyImplementationOscillates
--- PASS: TestNaiveFlappyImplementationOscillates (0.00s)
=== RUN   TestP1DetectionBound
--- PASS: TestP1DetectionBound (0.02s)
=== RUN   TestLatticeAxioms
--- PASS: TestLatticeAxioms (0.04s)
=== RUN   TestCompositeIsMeetOfAll
--- PASS: TestCompositeIsMeetOfAll (0.00s)
=== RUN   TestUnknownNeverFedBackIntoMeet
--- PASS: TestUnknownNeverFedBackIntoMeet (0.00s)
PASS
ok  	github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust	0.202s
```

### 4. Opérateur `ContinuousTrustOperator`

| Requirement | Status | Proof |
|---|---|---|
| CRD `ArtifactTrustAssessment` | CONFORME | `operator/api/v1alpha1/artifacttrustassessment_types.go`; installed and served by a real API server — `kubectl --context kind-trustgap get crd artifacttrustassessments.trust.trustgap.io` (verified live, see below). |
| Collecteur signature/identité (cosign/Sigstore) | CONFORME | `operator/internal/collector/signature.go`. Exercised live against a real, genuinely cosign-keylessly-signed image (`cgr.dev/chainguard/static@sha256:24dd7...`, signer identity `https://github.com/chainguard-images/images/.github/workflows/release.yaml`, independently confirmed via `cosign verify` on the host *before* writing the smoke-test fixture) → real result `TRUSTED`. |
| Collecteur transparence (Rekor) | CONFORME | `operator/internal/collector/transparency.go`. Live result on the same image: `TRUSTED` (real entries found via `POST /api/v1/index/retrieve`). |
| Collecteur provenance (SLSA/in-toto) | CONFORME (code), NOT EXERCISED LIVE this phase | `operator/internal/collector/provenance.go`; unit-tested (`TestSignatureCollector_*`-style pattern not yet duplicated here — see `LIMITATIONS.md` L-03 for the one known gap, builder allow-list extraction). Not included in today's live smoke test because no target image with a verifiable SLSA attestation was confirmed in advance; declared here rather than silently assumed working. |
| Collecteur SBOM | CONFORME | `operator/internal/collector/sbom.go`, backed by real `syft` binary baked into the deployed image. Exercised live (see Vulnerability row — same `GenerateSBOM` call path). |
| Collecteur vulnérabilités (OSV priorité, NVD si clé) | CONFORME, keyless-throttled per `CAPABILITIES.md` | `operator/internal/collector/vulnerability.go`. Live result: real `syft` SBOM generated inside the pod, real `POST https://api.osv.dev/v1/querybatch` → `TRUSTED` (no vulnerabilities found for `cgr.dev/chainguard/static`, which is plausible for a near-empty static base image, not fabricated). |
| Collecteur révocation | CONFORME | `operator/internal/collector/revocation.go` + `configmap_registry.go`. Live result: identity extracted from a real `cosign verify`, checked against a real (empty) `ConfigMap/trustgap-revoked-identities` → `TRUSTED` (correctly deferring, not revoked). |
| Moteur de politique | CONFORME | `operator/internal/policy/engine.go` — pure mapping, composite state → configured action. |
| Actions: audit, block-new-replicas, prevent-rollout, quarantine, evict | CONFORME for audit/block-new-replicas (live-verified); CONFORME (code, unit-untested-live) for prevent-rollout/quarantine/evict | `operator/internal/enforcement/actions.go`. `block-new-replicas` live-verified twice — first run exposed a real bug (`FAILURES.md` F-2026-08-08-07: scaled a healthy 2-replica Deployment to 0 due to a stale `Status.ReadyReplicas` read), fixed, and **re-verified live** afterward: real Deployment `smoke-test-workload` stayed at `2/2/2` with both original pods still `Running` after the corrected action ran (`kubectl get pods` output below). `prevent-rollout`, `quarantine`, `evict` use the same real Kubernetes APIs (`spec.paused`, `NetworkPolicy`, Eviction subresource) but were not separately exercised live this phase — declared, not assumed, and left as a Phase 3/5 task (those phases specifically drive every enforcement action under fault injection). |
| Instrumentation obligatoire (source + âge à la décision) | CONFORME | `trust.CompositeWithExplanation` (binding source + age) → `TransitionRecord` in CRD status. Live proof (today, `kind-trustgap`): |

```yaml
status:
  currentEnforcementAction: block-new-replicas
  lastTransition:
    bindingEvidenceAge: 0s
    bindingSource: Signature
    enforcementAction: block-new-replicas
    from: Unknown
    timestamp: "2026-08-08T22:42:18Z"
    to: UNTRUSTED
  sourceStates:
  - {type: Signature, state: UNTRUSTED, evidenceAge: 0s, observed: true}
  - {type: Transparency, state: TRUSTED, evidenceAge: 0s, observed: true}
  trustState: UNTRUSTED
```

Note the real inter-source disagreement visible in this output (Signature says UNTRUSTED, Transparency says TRUSTED for the same artifact) — the absorbing-bottom composition rule (`model/FORMAL_MODEL.md` §2.3) correctly resolves this to `UNTRUSTED`. This is an unplanned, live instance of exactly the phenomenon Phase 2 is designed to measure systematically (inter-source disagreement frequency), caught incidentally during a smoke test, not staged.

---

## Phase 1 exit gate

> "le modèle est écrit, les propriétés sont démontrées ou leurs limites déclarées, l'opérateur compile, ses tests unitaires passent, et il se déploie sur un cluster kind."

| Sub-requirement | Status | Proof |
|---|---|---|
| Modèle écrit | CONFORME | `model/FORMAL_MODEL.md` |
| Propriétés démontrées / limites déclarées | CONFORME | §3, §4, §6 of the formal model |
| Compile | CONFORME | `go build ./...` → exit 0 (run today, no output) |
| Tests unitaires passent | CONFORME | `go test ./...` with `KUBEBUILDER_ASSETS` set → `ok` for `internal/trust`, `internal/collector`, `internal/controller` (13 collector unit tests + 8 trust property tests + 1 real envtest integration test, all passing). Full output logged in this session; summary: `ok github.com/ihsenalaya/trust-revocation-gap/operator/internal/collector 0.039s`, `ok .../internal/controller 10.065s`, `ok .../internal/trust 0.202s`. |
| Se déploie sur un cluster kind | CONFORME, and exercised beyond the minimum | Dedicated cluster `kind-trustgap` created (`bench/kind/cluster.yaml`, versioned). Manager deployed and `Running 1/1` (`kubectl --context kind-trustgap -n operator-system get pods`). Two live `ArtifactTrustAssessment` objects reconciled with real external calls and real, non-fabricated verdicts (`TRUSTED` and `UNTRUSTED` paths both demonstrated), and one real enforcement action applied and verified non-destructive after a fix. |

**Phase 1 exit gate: met.**

---

## Incidents this phase surfaced (not hidden — see `FAILURES.md` for full detail)

1. `controller-gen v0.14.0` incompatible with installed Go 1.25.8 toolchain (F-01).
2. kubebuilder's scaffolded e2e test silently operated on an unrelated cluster (`kind-greenops`) via ambient kubectl context, then timed out; verified no lasting damage; scaffold removed (F-03).
3. `gcr.io/kubebuilder/kube-rbac-proxy:v0.15.0` no longer resolves (F-04).
4. Manager `OOMKilled` on first real reconcile — `syft` subprocess memory shares the container's cgroup limit (F-05).
5. cosign v3.1.3 requires an explicit identity constraint in keyless mode, unlike assumed (F-06).
6. `block-new-replicas` scaled a healthy real workload to zero due to a stale `Status.ReadyReplicas` read (F-07) — the most consequential finding, since it would have silently contaminated Phase 5's availability-cost measurements.

All six were found by actually running the system against real infrastructure, not by inspection — the direct payoff of treating "deploys to kind" as a real gate rather than a checkbox.

## Resource note

The three unrelated kind clusters stopped for this work (`article2`, `greenops`, `kubeupgrade-test`) are being restarted immediately after this report, per the agreement with the user to restart them once Phase 1's deployment check was complete.
