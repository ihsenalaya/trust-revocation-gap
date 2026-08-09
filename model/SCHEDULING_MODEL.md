# SCHEDULING_MODEL.md — Reconciliation under a staleness budget (Phase 4)

Formalizes the problem Phase 4 measures, before any experiment runs, so the schedulers being compared are answering the same well-posed question rather than "compare two arbitrary time periods" (explicitly forbidden by the mission brief).

---

## 1. Problem statement

**Given:**
- A set of artifacts `A = {a_1, ..., a_n}`, each with a criticality `crit(a) ∈ {Low, Medium, High, Critical}` (already a field on `ArtifactTrustAssessmentSpec`, §Phase 1).
- A set of evidence sources `S = {sig, transparency, provenance, sbom, vuln, revocation}` (`model/FORMAL_MODEL.md` §2.1), each with an empirically measured propagation bound `δ_i` — measured in Phase 2, not assumed. As of this document, `δ_i` for `transparency` (Rekor inclusion latency) is measured directly: median 18s, P95 359.85s, P99 525.57s, max 68575s, from 944 real sampled Fulcio-backed log entries (`results/propagation/propagation_distributions.json`). Fulcio certificate validity (a related but distinct quantity — how long an identity stays valid once issued, not how fast an event propagates) is median 600s (exactly Fulcio's documented 10-minute short-lived-cert design), with a heavy tail up to 2,592,000s (30 days) for a minority of certificates. `δ_i` for `vulnerability` (OSV/NVD/GHSA publication lag) is being measured as of this writing (Phase 2's timestamp-sampling pipeline) and will be substituted here, not invented, once available — this document does not wait on a placeholder number to be structurally correct.
- A staleness budget `τ(a)`, the maximum time any configured source for artifact `a` may go unchecked (mission: "sous garantie de péremption τ"). `τ` may scale with criticality (a `Critical` workload may warrant a tighter `τ` than a `Low` one), but is otherwise a single upper bound per artifact, not per source — matching the CRD's existing `stalenessBudget` field (one value per `ArtifactTrustAssessment`).

**Decision:** for every `(artifact, source)` pair and every point in time, whether to issue a check (an external request: a registry pull, a Rekor query, a vulnerability-DB query, an API-server read) now or later.

**Objective:** minimize total external cost — `Σ` over sources of requests issued over the measurement window — **subject to** the constraint that for every `(a, i)` pair, the real-world interval between two successive successful checks of source `i` for artifact `a` never exceeds `τ(a)`.

**Why this is not "compare two arbitrary periods":** the constraint (`τ` respected) is checked as a hard pass/fail condition per run, not folded into the cost metric — a scheduler that violates `τ` even once is reported as violating it, with the measured violation rate, not silently averaged away by a lower mean cost.

This is a special case of a **rate-allocation / sweep-covering problem**: `|A| × |S|` independent "must be polled at least once every `τ`" constraints, sharing a global cost budget. It resembles classical periodic real-time scheduling (Liu & Layland-style task systems) with one important difference: unlike a real-time task's execution time, `δ_i` is not under this system's control and is a property of the external source — the scheduler cannot make Rekor propagate faster, it can only decide how often to *ask*.

---

## 2. Property P1's connection to this problem (restated precisely)

`model/FORMAL_MODEL.md` §3's P1 bound (`δ_i + τ + ε`) is exactly the detection-latency consequence of whatever scheduler is chosen, **provided** that scheduler is genuinely `τ`-respecting (its own §3 condition 1). Phase 4's experiment is, in one sense, a direct empirical test of that condition across five different schedulers: does each one actually keep every `(a,i)` pair's check interval `≤ τ`, under real load, or does it silently drift?

---

## 3. The four schedulers under this project's control

All four are implemented as alternate reconciliation strategies inside the same operator (`operator/internal/controller`), so that differences in measured cost/CPU/memory reflect the *scheduling policy*, not a different codebase.

1. **Periodic uniform** — check every configured source for every artifact exactly every `τ(a)`, unconditionally. This is what the operator already does today (`ctrl.Result{RequeueAfter: ata.Spec.StalenessBudget.Duration}`) — the Phase 4 baseline that was already built, not a new implementation.
2. **Event-driven** — check a source only in response to an observable trigger on the *workload* side (a watch event: the target Deployment or its Pods changing). No periodic re-check happens absent such an event.
   - **A structural prediction, stated before running the experiment so the result cannot be quietly adjusted afterward to fit:** this strategy should perform *poorly* against exactly the threats this mission's threat model (A3, `model/FORMAL_MODEL.md`) cares about most, because a signer revocation, a new CVE, or a Rekor-visible change to an artifact's status has **no corresponding Kubernetes-observable event** — the workload's Pods do not change when its signer is revoked. A purely event-driven scheduler is therefore expected to leave such faults undetected indefinitely (until some unrelated event, e.g. a pod restart for an unrelated reason, happens to trigger a check). This is not a strategy this project invented to make a straw man look bad — it is a real strategy fairly implemented; the experiment either confirms this prediction with real Δ_rec numbers (likely: effectively unbounded for A3-class faults) or it does not, and either outcome is reported.
3. **Hybrid** — periodic re-check at a long interval (a safety net, e.g. `10 × τ`, deliberately looser than the primary guarantee to save cost) **plus** immediate event-driven re-check on workload-side watch events. Bounds worst-case detection latency by the long periodic interval while getting fast response when a correlated cluster event does happen to occur.
4. **Adaptive** — per-source check interval `= min(τ(a), g(crit(a), i))`, where `g` shortens the interval for higher-criticality workloads and for sources with either a short measured `δ_i` (fast-changing evidence is worth checking more often) or a high measured inter-source disagreement rate (Phase 2's own measurement of how often sources disagree — a volatile source is checked more often than a stable one), while never exceeding `τ(a)`. This is the scheduler this project's own contribution is: informed by Phase 2's real measurements, not a fixed constant.

---

## 4. Mandatory baselines — real systems, not descriptions

Per the mission's explicit anti-strawman rule ("comparer ton opérateur à un contrôleur d'admission seul serait un homme de paille"), the comparison set also includes:

5. **Naive "recheck everything every cycle"** — every configured source for every artifact is checked on a short, fixed tick (e.g. 30s) regardless of `τ`, unconditionally. The maximal-cost, trivially-`τ`-compliant extreme.
6. **Kyverno**, with background scan enabled (its real post-admission re-evaluation mechanism) — installed and run, not simulated.
7. **Trivy Operator** — installed and run.
8. **Sigstore Policy Controller** — installed and run.

These three are real, independently-maintained projects that already do some form of post-admission re-evaluation (the mission's own Related Work framing: this project's contribution is measuring the propagation-to-enforcement gap and staleness guarantees, not inventing re-evaluation). Installing them for real, under the same experimental conditions, is what makes the comparison a real one rather than a strawman.

---

## 5. Metrics (all five measured for every scheduler/baseline)

1. **`Δ_rec` measured** — real, injected-fault-to-detection latency (using the Phase 3 fault bench's controllable, replayable scenarios as the fault source, so the same fault is presented to every scheduler under comparison).
2. **External cost** — count of real requests issued, broken down by destination (registry, Rekor, vulnerability DB, Kubernetes API server).
3. **CPU** — real, measured (`kubectl top` / cgroup stats), not estimated.
4. **Memory** — same.
5. **Requests per source** — external cost broken down per evidence source, to see which source dominates cost under each strategy.
6. **`τ` compliance** — for every `(a, i)` pair, the real measured maximum inter-check interval, compared against the configured `τ(a)`; reported as a violation rate, not folded into a mean.

---

## 6. What "N ≥ 30" means here

Per the mission's general repetition rule, each scheduler × fault-scenario combination is run `N ≥ 30` times where feasible; the real `N` actually achieved, and why, is declared in `results/scheduling/` and `CONFORMITE-P4.md` — never asserted as 30 if fewer were run.
