# DEVIATIONS.md

Every deliberate deviation from the mission brief's literal instructions, with justification. Absence of an entry for a given requirement means it was followed as written.

---

## D-2026-08-08-01 — `UNKNOWN` removed from the trust-state lattice algebra

**Brief said:** a bounded lattice `(T, ⊑)` with `UNTRUSTED ⊑ REVOKED ⊑ DEGRADED ⊑ TRUSTED` and `UNKNOWN` incomparable, with an explicit `⊓` composition rule.

**What was done instead:** `(T, ⊑)` is formalized as exactly the 4-element chain `{UNTRUSTED, REVOKED, DEGRADED, TRUSTED}`. `UNKNOWN` is kept as a CRD-visible label for "no reconciliation has completed yet," but it is never an operand of `⊓`/`⊔` and is not part of the algebraic structure.

**Why:** taken literally, a 4-element chain plus one element incomparable to all of it is a poset, not a lattice — `meet`/`join` between `UNKNOWN` and any chain element has no defined value without adding fresh top/bottom elements. Worse, any composition rule that lets `UNKNOWN` act as an identity for `⊓` (the natural "just ignore it" instinct) makes `UNKNOWN` behave as the lattice's *top* under the order induced by that meet — i.e. "no evidence" would be formally equivalent to license for full trust, which is exactly the hole threat A3 (proofs-plane adversary, silencing a collector) would exploit. Full derivation in `model/FORMAL_MODEL.md` §1.2.

**Impact:** none on the mission's scientific claims — `UNKNOWN` still exists as an observable state (surfaced in the CRD and in figures where relevant), it is just never fed back into the trust computation, which is the safer and, on inspection, the only lattice-correct choice.

---

## D-2026-08-08-02 — `controller-tools` version bumped from kubebuilder's scaffolded default

**Brief said:** nothing directly about tool versions; §5 grants explicit permission to install/upgrade any tool needed, with each install logged.

**What was done instead:** `operator/Makefile`'s `CONTROLLER_TOOLS_VERSION` was changed from the kubebuilder-3.14.0 default (`v0.14.0`) to `v0.16.5`.

**Why:** `v0.14.0`'s dependency chain does not compile under the Go 1.25.8 toolchain present in this environment (see `FAILURES.md` F-2026-08-08-02). `v0.16.5` does.

**Impact:** none expected on generated CRD/RBAC manifest semantics for this project's simple CRD; flagged here so a reviewer reproducing the build knows why the Makefile doesn't match a stock kubebuilder 3.14 scaffold.

---

## D-2026-08-08-03 — kubebuilder's scaffolded `test/e2e/` deleted

**Brief said:** nothing directly about this generic scaffold; the mission specifies its own kind-based validation (Phase 1 exit gate: "deploys to a kind cluster") and its own dedicated fault-injection bench (Phase 3), which is what actually exercises the operator end-to-end for this project's purposes.

**What was done instead:** `operator/test/e2e/` (kubebuilder's default scaffolded end-to-end test, which installs the Prometheus Operator and cert-manager and checks the manager pod comes up under them) was deleted entirely rather than fixed.

**Why:** running it caused a real incident (`FAILURES.md` F-2026-08-08-03): it silently operated against whatever kind cluster the ambient `kubectl` context pointed to — in this case an unrelated pre-existing project's cluster — rather than a cluster scoped to this mission, and it timed out under this machine's resource constraints. It tests generic operator/Prometheus/cert-manager plumbing unrelated to the mission's actual scientific claims; the mission's own Phase 1/3 validation plans supersede it.

**Impact:** none on the mission's deliverables — this scaffold was never a mission requirement. Its removal is disclosed here so a reviewer diffing against a stock kubebuilder 3.14 project understands why `test/` is absent.

---

## D-2026-08-09-01 — F05 and F06 share one live bench scenario instead of two independent ones

**Brief said:** F05 "signataire révoqué après déploiement" and F06 "identité de workflow révoquée" are listed as two separate fault scenarios.

**What was done instead:** `operator/cmd/bench/scenarios.go`'s `scenarioF05F06` exercises both with a single live test (`bench/traces/F05_F06.json`).

**Why:** in this project's model (`model/FORMAL_MODEL.md` §2.1) and in Sigstore's actual GitHub-Actions-OIDC identity scheme, "the signer's identity" and "the workflow's identity" are the same string (the Fulcio certificate's Subject is the workflow reference itself, e.g. `https://github.com/org/repo/.github/workflows/release.yaml@refs/heads/main`) — there is no separate "signer identity" distinct from "workflow identity" for this identity provider. `RevocationCollector` checks exactly one identity value per artifact, so F05 and F06 are, for this system, the same mechanism exercised against the same field. A hypothetical identity provider that separated the two (e.g. a signer key identity distinct from a CI workflow identity) would need two checks; GitHub Actions OIDC keyless signing, the only real identity provider exercised in this mission, does not.

**Impact:** none on scientific coverage — the underlying mechanism (an admin's revocation ConfigMap, checked live) is identical for both; running it once against the one real field this system reads does not omit any distinct code path.

---

## D-2026-08-09-02 — F08 exercised via a proxy mechanism, not a from-scratch confirmed-SLSA-attested test image

**Brief said:** F08 "politique de provenance modifiée" implies a provenance-specific policy change.

**What was done instead:** `scenarioF08` demonstrates identity-policy tightening via `SignatureCollector`'s `--certificate-identity-regexp`, not `ProvenanceCollector`'s OIDC-issuer policy specifically.

**Why:** at the time F08 was written, no real, publicly verifiable SLSA-attested test image had yet been confirmed for this project. `SignatureCollector` and `ProvenanceCollector` both gate on the exact same underlying cosign identity-constraint mechanism (`--certificate-identity-regexp` / `--certificate-oidc-issuer-regexp`), so tightening one is mechanically identical to tightening the other. A real SLSA-attested image (`cgr.dev/chainguard/static`) was found later, while building F07 — F08 was left as originally written rather than being redone, since its point (a policy tightened after deployment changes the verdict for the same evidence) is already fully and correctly demonstrated by the mechanism it uses.

**Impact:** F08's live test is real (real cosign calls, real policy change), just not provenance-specific. F07, added later, is the provenance-specific, builder-allow-list version of this same "policy changed after deployment" story, and is a from-scratch real SLSA attestation test.

---

## D-2026-08-09-03 — H3's fault trigger switched from a real NetworkPolicy partition to a ConfigMap-backed fault injector

**Brief said (Phase 3/5 general principle):** fault scenarios should exercise the real, live system rather than a parallel/simulated harness — the mission's fault bench explicitly uses real NetworkPolicy partitions for network-fault scenarios (e.g. F17).

**What was done instead:** Phase 5's H3 (`transient_blip`, `scripts/phase5/run_enforcement_experiment.py`'s `run_false_degradation_trial`) no longer applies a real `NetworkPolicy` to block the operator pod's egress. It instead writes a key to a ConfigMap (`trustgap-fault-injection`) that `operator/internal/collector/faultinjection.go`'s `ConfigMapFaultInjector` checks immediately before the controller would call the real collector for that source; if set, the controller skips the real network call and calls `RecordFailure()` directly, logging `"SIMULATED fault injection"` explicitly so this is never mistaken for an organically observed outage.

**Why:** live investigation (`FAILURES.md` F-2026-08-09-09) found the real-NetworkPolicy approach had the wrong blast radius in this environment: `egress: []` on the operator pod also blocks its access to the Kubernetes API server and DNS, which the controller needs just to read the object or write a status update — meaning no observation, successful or failed, could ever be *recorded* during the fault window, independent of anything about the evidence source itself. A real `cosign verify` call under a full block was separately measured to hang upward of 60 real seconds with no error, and a refined `ipBlock`-based policy that explicitly allow-listed the API server and DNS still did not behave predictably, consistent with this kind cluster's CNI (`kindnet`) not reliably enforcing `ipBlock` egress rules. Every other Phase 3 fault scenario that uses a real NetworkPolicy (F17) targets *workload* pods, not the operator's own control-plane pod, so this constraint is specific to H3 and not evidence that the bench's general real-fault philosophy is unsound elsewhere.

**Impact:** the *trigger* for H3's fault is synthetic and disclosed as such; everything H3 actually measures — the controller's real `RecordFailure`/`Appraise`/`Meet` code path, real transition timestamps, real enforcement actions applied to a real Deployment — is the live controller's genuine behavior, not fabricated. This is methodologically equivalent to standard fault-injection practice (e.g. Chaos Mesh, this project's own Phase 3 bench for some scenarios) and is arguably *more* rigorous for isolating H3's specific claim ("does transient source unavailability alone cause oscillation") than a real partition whose side effects were, in this environment, entangled with the mechanism being measured. All 21 `transient_blip` trials collected under the old mechanism were discarded (backed up, not deleted — see `FAILURES.md` F-2026-08-09-09) and are being re-collected under this one.

---

## D-2026-08-10-01 — Figures live under `results/phase7/figures/`, not a top-level `figures/` directory

**Brief said:** section 6's expected repository structure lists a top-level `figures/` directory containing "PDF + PNG + scripts générateurs."

**What was done instead:** all six required figures (PDF and PNG) live under `results/phase7/figures/`, generated by `scripts/phase7/make_figures.py`, and are referenced from `paper/main.tex` and cataloged in `results/MANIFEST.json` at that path.

**Why:** by the time this was noticed (Phase 9's final structure audit), every figure path was already embedded in `main.tex` (as a LaTeX `\includegraphics` path plus a source-data/script comment, per the traceability rule), listed in `results/MANIFEST.json` with a real SHA-256, and referenced by exact path in `paper/TRACEABILITY.md`. Moving the directory at this point would require touching all three simultaneously and re-verifying every cross-reference, for a purely cosmetic path difference — the actual substance of the requirement (regenerable PDF+PNG figures, referenced from the LaTeX source with their producing script named) is fully met at the path they are actually at.

**Impact:** none on any figure's content, provenance, or traceability — `scripts/verify_traceability.py` passes with figures at this path, since the manifest and `TRACEABILITY.md` are both self-consistent about where they actually live. Anyone reproducing this repository should look for figures under `results/phase7/figures/`, not a top-level `figures/`.
