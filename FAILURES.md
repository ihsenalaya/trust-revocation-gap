# FAILURES.md

Log of every command that failed during this mission, per §2.3 of the mission spec: command, error, timestamp, resolution attempts. Nothing here is hidden or silently worked around without being logged first.

---

## F-2026-08-08-01 — `sudo` unavailable for `/usr/local/bin` tool install

- **When:** 2026-08-08, Phase 0.
- **Command:** `sudo mv /tmp/cosign /usr/local/bin/cosign`
- **Error:** `sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper` / `sudo: a password is required`
- **Attempts:**
  1. Direct `sudo mv` — failed (no interactive TTY for password).
  2. Checked `ls -ld /usr/local/bin` — root-owned, `755`, not writable by the current user.
  3. Installed to `~/.local/bin` instead (already first on `$PATH`) — succeeded.
- **Resolution:** `cosign` and `grype` installed under `~/.local/bin`. No functional loss. Logged because any *future* tool requiring a true system-level install (e.g. an apt package with native library dependencies not shippable as a static binary) will hit the same wall and will need a user-mediated `sudo` step at that time.

---

## F-2026-08-08-02 — `kubebuilder create api` post-scaffold `make generate` failure

- **When:** 2026-08-08, Phase 1.
- **Command:** `kubebuilder create api --group trust --version v1alpha1 --kind ArtifactTrustAssessment --resource=true --controller=true`
- **Error:**
  ```
  # golang.org/x/tools/internal/tokeninternal
  /home/ihsen/go/pkg/mod/golang.org/x/tools@v0.16.1/internal/tokeninternal/tokeninternal.go:78:9: invalid array length -delta * delta (constant -256 of type int64)
  make: *** [Makefile:179: .../bin/controller-gen-v0.14.0] Error 1
  Error: failed to create API: unable to run post-scaffold tasks of "base.go.kubebuilder.io/v4": exit status 2
  ```
- **Root cause:** `kubebuilder` 3.14.0 (Jan 2024 release) pins `controller-tools v0.14.0`, whose transitive dependency `golang.org/x/tools@v0.16.1` fails a constant-overflow check introduced by the Go 1.25.8 compiler (installed in this environment, released well after `x/tools@v0.16.1`). This is a toolchain-vintage mismatch, not a logic bug in the operator.
- **Attempts:**
  1. Re-ran `kubebuilder create api` as-is — same failure (deterministic).
  2. Inspected `bin/` and confirmed the API/controller Go source files were scaffolded successfully *before* the failing `make generate` post-step — the failure is isolated to code generation, not scaffolding.
  3. Bumped `CONTROLLER_TOOLS_VERSION` in `operator/Makefile` from `v0.14.0` to `v0.16.5` (a controller-tools release built against a newer `x/tools`) and re-ran `make generate` — succeeded. `make manifests` also confirmed working afterward.
- **Resolution:** `operator/Makefile`'s `CONTROLLER_TOOLS_VERSION` is pinned to `v0.16.5` for the remainder of this project. This is a one-line, disclosed deviation from kubebuilder's default scaffold — see `DEVIATIONS.md`.

---

## F-2026-08-08-03 — kubebuilder's scaffolded e2e test touched an unrelated cluster and timed out

- **When:** 2026-08-08, Phase 1.
- **Command:** `go test ./...` (which includes kubebuilder's default-scaffolded `operator/test/e2e/e2e_test.go`).
- **Error:** `kubectl wait deployment.apps/cert-manager-webhook --for condition=Available --namespace cert-manager --timeout 5m failed with error: (exit status 1) error: timed out waiting for the condition` after 323 seconds.
- **What actually happened, checked directly, not assumed:**
  1. The scaffolded e2e test does not create its own kind cluster — it operates against whatever cluster `kubectl`'s *current context* points to. That context was `kind-greenops`, an unrelated pre-existing project's cluster, not anything created for this mission.
  2. The test applied the Prometheus Operator bundle and cert-manager to `kind-greenops`, then timed out waiting for `cert-manager-webhook` to become ready — most likely because this machine was simultaneously running three other unrelated kind clusters (`article2`, `greenops`, `kubeupgrade-test`) plus this test's workload on 7.1GB total RAM (see `CAPABILITIES.md` §2, §6).
  3. The test's own `AfterAll`/cleanup steps ran (`kubectl delete -f` for both bundles, then `kubectl delete ns operator-system`) before the process exited.
- **Verification performed before concluding "no harm done":** directly queried `kind-greenops` after the fact — `cert-manager` namespace: not found (cleaned up). `operator-system` namespace: not found (cleaned up). `monitoring.coreos.com`/cert-manager CRDs: none present. One deployment in that cluster (`greenops-ai-sovereign-finops-operator`, in `CrashLoopBackOff`) was investigated specifically because it looked suspicious: `kubectl describe` showed the pod is **45 days old** with 730 accumulated restarts and an image tag of `dev-probes2` — i.e. a pre-existing, long-running crash loop unrelated to this test run, not new damage. A test run causing damage would produce a *new* pod, not one 45 days old.
- **Root cause:** kubebuilder's default e2e scaffold assumes it owns the ambient kubectl context, which is an unsafe assumption on a shared development machine with many unrelated clusters/contexts configured.
- **Resolution:** the entire `operator/test/e2e/` scaffold was deleted — it tests generic "does an operator deployment come up under Prometheus+cert-manager" boilerplate unrelated to this mission's own validation plan (Phase 1's explicit kind deployment check, Phase 3's dedicated fault-injection bench). See `DEVIATIONS.md`. Going forward, all kind operations for this project explicitly target a dedicated `kind-trustgap` cluster/context, never the ambient current-context, specifically to prevent a recurrence of this.

---

## F-2026-08-08-04 — `gcr.io/kubebuilder/kube-rbac-proxy:v0.15.0` no longer resolves

- **When:** 2026-08-08, Phase 1, first deploy to `kind-trustgap`.
- **Error:** `kubelet: Failed to pull image "gcr.io/kubebuilder/kube-rbac-proxy:v0.15.0": ... failed to resolve reference: not found`. Manager pod stuck at `1/2 Ready`.
- **Root cause:** the kube-rbac-proxy image kubebuilder 3.14's scaffold pins for the metrics-auth sidecar has been removed/moved at that registry+tag.
- **Attempts:** confirmed via `kubectl describe pod` that the *manager* container itself pulled and started fine (only the sidecar failed), ruling out a network or image-build problem with our own image.
- **Resolution:** disabled the `manager_auth_proxy_patch.yaml` kustomize patch (commented out, exactly as the scaffold's own inline comment says to do to run without the proxy). This is a kind-only research bench, not internet-exposed, so unauthenticated metrics are an acceptable trade — see `DEVIATIONS.md`.

---

## F-2026-08-08-05 — manager pod `OOMKilled` (exit 137) on first real reconcile

- **When:** 2026-08-08, Phase 1, first live reconcile against a real signed image (`cgr.dev/chainguard/static@sha256:24dd...`).
- **Error:** `kubectl describe pod` showed `Last State: Terminated, Reason: OOMKilled, Exit Code: 137` immediately after the controller's first reconcile loop, which invoked `syft` (via `VulnerabilityCollector`) as a subprocess.
- **Root cause:** the manager container's memory limit was kubebuilder's scaffolded default (128Mi). Kubernetes memory limits apply to the whole container cgroup, including subprocesses `exec.Command` spawns — `syft` cataloging even a small real image pushed the process tree over that limit.
- **Attempts:** read the crash logs (`kubectl logs --previous`) and pod `describe` output directly rather than guessing; confirmed the ERROR-level collector log lines immediately before the kill were a red herring (a separate, already-diagnosed cosign flag issue, F-2026-08-08-06) and not the OOM's cause, by checking the `Last State`/`Exit Code` fields specifically.
- **Resolution:** raised `config/manager/manager.yaml` resource limits to `768Mi`/`1000m` (from `128Mi`/`500m`). Logged as a real, measured floor for this smoke test, not a tuned value — Phase 4/6 measure actual controller memory cost under load properly rather than relying on this ad hoc bump.

---

## F-2026-08-08-06 — cosign v3.1.3 requires an explicit identity constraint in keyless mode

- **When:** 2026-08-08, Phase 1, first live reconcile.
- **Error:** `Error: --certificate-identity or --certificate-identity-regexp is required for verification in keyless mode`, from `cosign verify`/`verify-attestation` called with no identity flags.
- **Root cause:** `SignatureCollector`/`ProvenanceCollector`/`RevocationCollector` were written assuming cosign's older behavior (verify any keyless signature when no identity constraint is given). cosign v3.1.3 (the version actually installed and pinned, per `CAPABILITIES.md`) made this constraint mandatory — discovered only by running the real binary against a real image, not from documentation assumed in advance.
- **Resolution:** all three collectors now pass `--certificate-identity-regexp ".*"` and `--certificate-oidc-issuer-regexp ".*"` by default when no specific identity/issuer is configured, preserving the documented "accept any keyless signature" v1 default behavior explicitly rather than omitting the flags.

---

## F-2026-08-08-07 — `block-new-replicas` scaled a healthy real workload to zero

- **When:** 2026-08-08, Phase 1, second live smoke test (UNTRUSTED path against a real unsigned `busybox` image with a real target Deployment).
- **What happened:** the `ArtifactTrustAssessment` correctly reached `UNTRUSTED` (real cosign verify found no signature) and correctly triggered `block-new-replicas`. After the action ran, `kubectl get deploy smoke-test-workload` showed `0/0/0` and both real, previously-`Running` pods were gone.
- **Root cause, found by reading the actual object, not assumed:** `Executor.blockNewReplicas` (`operator/internal/enforcement/actions.go`) set `spec.Replicas = &dep.Status.ReadyReplicas`. At the moment of that read, `ReadyReplicas` was `0` even though the Deployment had already reported `Available` roughly 25+ seconds earlier — most likely a controller-runtime informer-cache lag on a manager that had only just started. The action then patched `spec.Replicas` to `0`, and the Deployment controller dutifully scaled to zero, terminating both real running pods. This made `block-new-replicas` behaviorally indistinguishable from `evict` under this race — a serious correctness bug for a mission whose entire Phase 5 measures the *difference in availability cost* between enforcement strategies.
- **Attempts:**
  1. Checked `kubectl get pods` and `kubectl get deploy ... -o jsonpath='{.status}'` directly rather than assuming the cause — confirmed `Available` had already been true before the action ran, ruling out "the deployment genuinely wasn't ready yet" as the explanation.
  2. Traced the exact field read in the action's source and identified the stale/lagged `Status.ReadyReplicas` read as the mechanism.
- **Resolution:** rewrote `blockNewReplicas` to count actually-observed running pods directly via `listWorkloadPods` instead of trusting `Deployment.Status`, and to refuse to cap to `0` under any circumstance (if it cannot observe at least one running pod, it does nothing rather than guessing) — capping to zero is `evict`'s job, and the two must never collapse into each other. Re-verified afterward (see `conformite/CONFORMITE-P1.md`) that the corrected action caps growth without touching already-running pods.
- **Why this is logged as a failure and not quietly fixed:** this bug would have silently contaminated every Phase 5 "availability cost of `block-new-replicas`" measurement had it not been caught by actually running the code against a real cluster with a real workload, instead of only unit-testing the policy-mapping logic. It is direct evidence for why Phase 1's kind deployment gate exists.

---

## F-2026-08-09-01 — bench replay mismatch caused by `time.Time`'s monotonic reading

- **When:** 2026-08-09, Phase 3, first real bench scenario (F01) run through record → save → load → replay.
- **Error:** `REPLAY MISMATCH: F01` — `BindingAge` differed between the recorded trace and the offline replay by roughly 20-30 nanoseconds (e.g. `16.99µs` recorded vs `17.009µs` replayed). The composite verdict, binding source, and action were identical; only the sub-microsecond age value differed.
- **Root cause, isolated with a standalone repro (`/tmp/time_repro.go`) before touching the real code:** Go's `time.Time` carries an optional monotonic clock reading alongside the wall clock. `Sub()` between two `Time` values that both carry a monotonic reading uses it (for a measurement immune to wall-clock adjustments); `encoding/json`'s `MarshalJSON`/`UnmarshalJSON` always drop the monotonic reading (documented Go behavior). At record time, `bench.Record` computed verdicts (including `BindingAge = now.Sub(evidence.Timestamp)`) while both operands still carried live monotonic readings from `time.Now()`. After the trace round-tripped through JSON, replay recomputed the identical subtraction using wall-clock-only values. The two clock sources agree to within tens of nanoseconds for the same real instant, not exactly — enough to break the bench's core "replay reproduces the same verdict" guarantee at the nanosecond level, even though every verdict that matters at human timescales (the actual composite states, actions, and any age measured in seconds or more) was unaffected.
- **Resolution:** `bench.Record` now calls `start.Round(0)` (Go's documented idiom for stripping a `Time`'s monotonic reading) before computing verdicts, and every scenario constructor strips it from evidence timestamps the same way (`Timestamp.Round(0)`) at the moment they are created — in `recordEvent` for real collector calls, and inline for the disclosed-simulation scenarios (F16, F17, F18). This makes record-time and replay-time use the identical wall-clock-only arithmetic, so they match exactly rather than merely closely.
- **Why this is logged rather than silently patched:** it is a genuine, general lesson about Go's time package that would silently recur in any future scenario construction code that calls `time.Now()` directly instead of going through `recordEvent` — worth being explicit about for anyone extending this bench.

---

## F-2026-08-09-02 — `ConfigMapRevocationRegistry` could never actually store a real identity

- **When:** 2026-08-09, Phase 3, first live run of scenario F05/F06 (signer/workflow identity revocation) against `kind-trustgap`.
- **Error:** `ConfigMap "trustgap-revoked-identities" is invalid: data[https://github.com/chainguard-images/images/.github/workflows/release.yaml]: Invalid value: ...: a valid config key must consist of alphanumeric characters, '-', '_' or '.' ... regex ... '[-._a-zA-Z0-9]+'`
- **Root cause:** `ConfigMapRevocationRegistry` (`operator/internal/collector/configmap_registry.go`), written in Phase 1 and covered only by unit tests against an in-memory fake registry, stored revoked identities as raw ConfigMap **keys**. Every real Sigstore/GitHub-Actions-OIDC identity is a URL (`https://github.com/.../workflow.yaml@refs/...`), which contains `:`, `/`, and `@` — all rejected by Kubernetes' ConfigMap key validation. This meant the revocation mechanism, exactly as shipped at the end of Phase 1, **could never successfully revoke a single real identity** against a real API server — a correctness bug entirely invisible to unit tests using a fake registry, only surfaced by actually running the real mechanism against a real cluster.
- **Resolution:** `ConfigMapRevocationRegistry` now keys each entry by `sha256(identity)` in hex (Kubernetes-safe charset) via the newly exported `collector.IdentityKey`, storing the real identity string as the *value* for human auditability when inspecting the ConfigMap directly. The fault bench's F05/F06 scenario builder was updated to write through the same `IdentityKey` function, so bench and production always compute the same key.
- **Why this matters beyond this one bug:** it is direct, concrete evidence for why Phase 1's unit tests (which used a fake `RevocationRegistry`, per the mission's own rule that fakes are permitted only in unit tests) were not sufficient on their own — the bug was specifically in the *real* `ConfigMapRevocationRegistry` implementation the fakes exist to let you avoid calling in a unit test, and it took an actual live-cluster run (Phase 3) to find it.

---

## F-2026-08-09-03 — F05/F06 scenario used the wrong identity string, so revocation never matched

- **When:** 2026-08-09, Phase 3, second live run of F05/F06 (after fixing F-2026-08-09-02).
- **Symptom:** all three steps (before revocation, during, after) reported `composite=TRUSTED` — the revocation step never actually flipped to `REVOKED`, even though `setRevokedIdentities` reported success and the ConfigMap fix above was already in place.
- **Root cause, found by re-querying the real cosign output rather than trusting a previously-recorded value:** `operator/cmd/bench/scenarios.go`'s `chainguardIdentity` constant was `https://github.com/chainguard-images/images/.github/workflows/release.yaml` — missing the real Subject's `@refs/heads/main` suffix. `cosign verify -o json` against the real image was re-run and confirmed the actual Subject is `...release.yaml@refs/heads/main`. The scenario computed `IdentityKey` over the wrong (shorter) string when populating the ConfigMap, while `RevocationCollector` computed it over the real (longer) string extracted live from cosign — two different hash keys, so `IsRevoked` correctly returned `false` for a ConfigMap that, from the collector's perspective, never contained the identity it was actually checking.
- **Resolution:** corrected the constant to the exact, re-verified real Subject string, with a comment explaining why it must be re-checked rather than assumed if this scenario is ever pointed at a different test image.
- **Why this is logged rather than silently fixed:** two Phase-3-specific bugs (this one and F-2026-08-09-02) in a row were both "the test harness's own data was wrong," not the production code under test. That pattern is itself worth surfacing: constructing a live fault scenario correctly is exactly as error-prone as the production code it exercises, and both need the same live-verification discipline, not just the code being tested.

---

## F-2026-08-09-04 — `ProvenanceCollector` used a cosign predicate-type shorthand that never matches real SLSA v1.0 attestations

- **When:** 2026-08-09, Phase 3, implementing F07 (builder removed from allow-list) at the user's request to build a real solution rather than declare the scenario out of scope.
- **What happened:** `cosign verify-attestation --type slsaprovenance` against `cgr.dev/chainguard/static` (already confirmed, in Phase 1, to be genuinely signed) failed with `Error: none of the attestations matched the predicate type: slsaprovenance, found: https://slsa.dev/provenance/v1,https://apko.dev/image-configuration,https://spdx.dev/Document` — i.e. the image has real, verifiable attestations, but cosign's bare `slsaprovenance` shorthand does not match the modern SLSA v1.0 predicate type string those attestations actually use.
- **Root cause:** `cosign verify-attestation --help` shows three distinct SLSA shortcuts (`slsaprovenance`, `slsaprovenance02`, `slsaprovenance1`); the bare form apparently targets the older v0.2 predicate and does not match `https://slsa.dev/provenance/v1`. `operator/internal/collector/provenance.go` had hard-coded the bare shorthand since Phase 1, meaning it would report UNTRUSTED (no attestation found) for any image using modern SLSA v1.0 provenance — a real, silent coverage gap for exactly the predicate version real build pipelines are increasingly migrating to.
- **Verification before fixing:** re-ran with `--type slsaprovenance1` against the same real image and confirmed it verifies successfully, decoding to a real in-toto Statement with `predicate.runDetails.builder.id = "https://github.com/chainguard-dev/terraform-provider-apko"`.
- **Resolution:** `ProvenanceCollector.Collect` now tries `slsaprovenance1` then `slsaprovenance02` in order, using whichever cosign actually verifies against, rather than assuming one predicate version. This is exactly the kind of gap that would have quietly undermined F07 (and any real deployment's provenance checking) had it not been caught by testing against a real, live-verified attestation instead of only unit tests with a hand-constructed fake payload.

---

## F-2026-08-09-05 — cluster-wide networking incident (`kube-proxy`/CoreDNS crash-looping) + a decoupled-verdict bug in F17, found together

- **When:** 2026-08-09, Phase 3, first attempt at F17 (real network partition).
- **What happened:** F17's recorded trace showed `before=false` for the in-pod Rekor check — i.e. the control check, performed *before* any NetworkPolicy was applied, already failed. That is not what a partition test should show, so it was investigated rather than accepted.
- **Root cause #1 (real cluster incident, unrelated to this project's code):** `kubectl -n kube-system get pods -l k8s-app=kube-proxy` showed both replicas in `CrashLoopBackOff`/`Error` with `"too many open files"` in their logs; CoreDNS was `0/1 Ready` with `[ERROR] plugin/kubernetes: Failed to watch`. Traced to resource exhaustion (Linux `fs.inotify.max_user_instances` defaults to 128, a well-documented kind-on-WSL2 limitation) from running 4 kind clusters simultaneously on this machine. Fixed, with the user's approval, by stopping the 3 unrelated clusters (`article2`, `greenops`, `kubeupgrade-test`) again and restarting `kube-proxy`/CoreDNS — both came back `1/1 Ready` immediately, and a real `wget` from inside a test pod to `rekor.sigstore.dev` succeeded afterward, confirming the fix.
- **Root cause #2 (a real bug in the scenario code, found only because #1 forced a close look at the trace):** `scenarioF17` computed `beforeOK`/`duringOK` from the real in-pod check but then constructed `evBefore`/`evDuring` as **hardcoded** `EventSuccess`/`EventFailure` values, completely ignoring those booleans. The recorded verdict was therefore never actually derived from the real network test — it would have shown the same "before healthy, during broken" story regardless of what the cluster was actually doing. This was invisible until the cluster incident produced a `before=false` that contradicted the hardcoded "always succeeds" event, exposing the mismatch.
- **Resolution:** `scenarioF17` now derives `evBefore`/`evDuring` from `beforeOK`/`duringOK` via a small `toEvent` helper, so the recorded verdict is genuinely computed from the real check's outcome. Re-run after both fixes; see the trace for the corrected result.
- **Why both are logged together:** the cluster incident is what made the pre-existing decoupled-verdict bug visible at all. A quieter cluster (or a less careful reading of "why is `before` false") would have let F17 silently report a scripted-looking result that happened, by luck, to match what a real partition test should show — exactly the kind of unverified success the mission's rules exist to prevent.
