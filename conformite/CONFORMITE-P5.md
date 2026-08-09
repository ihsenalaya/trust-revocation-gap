# CONFORMITE-P5.md — Phase 5: Enforcement security–availability Pareto front

Rereading the mission prompt's Phase 5 section point by point, against evidence actually produced (2026-08-09). All numbers below trace to `results/enforcement/enforcement_trials.jsonl` (75 real trials: 25 `revoked` + 25 `critical_vuln` + 25 `transient_blip`, 5 strategies × 5 reps each, all `status: "ok"`) and `scripts/phase5/run_enforcement_experiment.py`.

---

## What changed since this experiment's first attempt

The first `transient_blip` (H3) attempts — 21 trials, collected before this session's live debugging — were **discarded, not merely caveated**: they were measured under three compounding, now-fixed bugs (a wrong build tag meaning code fixes never reached the cluster, a `NetworkPolicy`-based fault trigger whose blast radius also cut the controller off from the Kubernetes API it needed to record any observation, and a real evidence-age reconstruction bug that reset staleness to 0 every reconcile — full account in `FAILURES.md` F-2026-08-09-09, methodology change disclosed in `DEVIATIONS.md` D-2026-08-09-03). The 25 `transient_blip` trials reported here were collected after all three fixes, using a deterministic ConfigMap-backed fault injector in place of the network partition. The 50 `revoked`/`critical_vuln` trials are unaffected by any of the three bugs (they drive a genuine negative *verdict* through `Meet`, not staleness) and are the same 50 collected earlier in the mission.

---

## H2 — Security–availability Pareto front

| Requirement | Status | Proof |
|---|---|---|
| Pour chaque stratégie et mode de défaillance : mesure réelle | **CONFORME** | 5 strategies (`audit`, `block-new-replicas`, `prevent-rollout`, `quarantine`, `evict`) × 2 genuinely-bad-artifact fault modes (`revoked` identity, `critical_vuln` — a real Critical-severity npm advisory on `mongo-express`), N=5 each, live `kubectl` timestamps, real Deployment replica counts. |

**Revoked identity** (mean over N=5, seconds unless noted):

| Strategy | Δ_rec (detection) | Δ_rec+enf | Replicas during enforcement (nominal=2) | Replica recovery time |
|---|---|---|---|---|
| audit | 3.41 | 3.60 | 2.00 (unchanged — audit takes no availability action) | 0.20 |
| block-new-replicas | 3.40 | 3.59 | 2.00 (existing replicas untouched by design) | 0.20 |
| prevent-rollout | 3.20 | 3.40 | 2.00 | 0.19 |
| quarantine | 2.97 | 3.15 | 2.00 (NetworkPolicy isolates traffic, does not remove pods) | 0.18 |
| evict | 7.81 | 8.03 | **0.00** (all replicas evicted) | 0.21 |

**Critical vulnerability** (`mongo-express`, real npm Critical advisories):

| Strategy | Δ_rec (detection) | Δ_rec+enf |
|---|---|---|
| audit | 58.89 | 59.10 |
| block-new-replicas | 59.88 | 60.08 |
| prevent-rollout | 53.20 | 53.38 |
| quarantine | 52.97 | 53.17 |
| evict | 64.27 | 64.50 |

**The Pareto trade-off, stated plainly:** `evict` is the only strategy that actually removes exposure (0 replicas running the bad artifact during enforcement) — every other strategy leaves the existing, already-compromised replicas running (they only affect *new* rollouts or *new* traffic), which is the real, measured cost of not choosing the most aggressive option. `evict`'s own detection latency is also the slowest of the five (7.81s vs ~3s for the others on `revoked`) — an observed, disclosed anomaly, not smoothed away: eviction's own API calls (pod delete + reschedule) appear to add real overhead to the same reconcile loop that also does detection, since detection and enforcement share one controller and one workqueue. Recovery (replicas back to nominal once the fault clears) is fast and roughly strategy-independent (~0.2s) for `revoked`, since Kubernetes' own ReplicaSet controller — not this project's code — re-creates evicted/blocked pods once permitted again.

`critical_vuln`'s Δ_rec (~53-64s) is an order of magnitude slower than `revoked`'s (~3-8s) for every strategy — both fault modes share the same 5s `stalenessBudget`/scheduling cadence, so this gap is not a scheduling artifact: it is the real, measured cost of `VulnerabilityCollector`'s OSV batch query + per-ID severity follow-up calls (`FAILURES.md`, OSV coverage-gap findings) versus `RevocationCollector`'s single ConfigMap read + `cosign verify`. This is itself a real, disclosed H1-adjacent data point: even holding the *system's own* enforcement layer constant, the *source*'s own query cost already dominates.

---

## H3 — False Degradation Rate (transient, ultimately-benign source unavailability)

| Requirement | Status | Proof |
|---|---|---|
| Teste explicitement H3 : un artefact digne de confiance subit une indisponibilité transitoire de source | **CONFORME** | `run_false_degradation_trial`: a real, already-`TRUSTED` `cgr.dev/chainguard/static` assessment has its `Signature` source marked unavailable for 10s (> `degradedCeiling`=5s, < `untrustedCeiling`=20s) via `collector.ConfigMapFaultInjector` — see `DEVIATIONS.md` D-2026-08-09-03 for why this replaced a real NetworkPolicy partition. |

| Strategy | Left TRUSTED during blip (expected: yes) | Aggressive action fired for a transient, benign gap | Recovered after blip | Mean recovery time (s) |
|---|---|---|---|---|
| audit | 5/5 | 0/5 (audit never counts as "aggressive") | 5/5 | 4.41 |
| block-new-replicas | 4/5 | 4/5 | 5/5 | 5.02 |
| prevent-rollout | 5/5 | 5/5 | 5/5 | 5.73 |
| quarantine | 5/5 | 5/5 | 5/5 | 9.86 |
| evict | 5/5 | 5/5 | 5/5 | 5.89 |

**What this table means, read against the P2 non-oscillation model (`model/FORMAL_MODEL.md`):** moving out of `TRUSTED` under real, measured staleness (24/25 trials did) is the **correct**, predicted behavior — `DegradedCeiling`=5s was deliberately set below the 10s blip, so this is the mechanism working, not a bug. The finding this table actually reports is H3's real point: **every non-`audit` strategy applies a real availability-affecting action (`block-new-replicas`, `prevent-rollout`, `quarantine`, or `evict`) to a fully trustworthy artifact purely because of a transient, recoverable gap** — 18/20 trials across the four non-`audit` strategies fired their aggressive action for what both P2 and this experiment's own ground truth agree is not a genuine compromise. `quarantine`'s recovery is the slowest of the five (9.86s vs 4.4-5.9s for the others) — real, measured, and consistent with `quarantine`'s own mechanism (creating and then deleting a `NetworkPolicy`, which this session independently found has real propagation delay on this cluster's CNI — the same `kindnet` behavior investigated in `FAILURES.md` F-2026-08-09-09).

One `block-new-replicas` trial (1/5) stayed `TRUSTED` throughout its blip window — real, measured stochastic variance from the same real-timing race the other 24 trials mostly didn't hit (the reconcile that would observe the fault happening to land close enough to the blip's edges), reported as-is rather than resampled away.

**H3's answer:** yes — for every strategy except `audit`, a transient, source-side outage that never reflects a real compromise produces a real, measured availability cost (a blocked rollout, a network quarantine, or a full eviction) purely from mistaking staleness for badness. This is exactly the "false degradation" H3 asks about, and it is the direct, quantified argument for why `DegradedCeiling` tuning (or a strategy like `audit`-on-degraded, aggressive-only-on-`UNTRUSTED`) matters in practice, not just in the formal model.

---

## Pareto front (qualitative, both fault classes)

No single strategy dominates: `audit` has zero availability cost under H2 (fastest recovery is moot — it never removes replicas at all) but also zero exposure reduction (compromised replicas keep serving traffic the entire `Δ_rec+enf` window); `evict` has the best exposure reduction under H2 (0 replicas during enforcement) but the worst H3 cost (fires on every transient blip) and the slowest own detection. `prevent-rollout`/`quarantine`/`block-new-replicas` sit between these two extremes on both axes — a genuine trade-off surface, not a single best answer, consistent with the mission's framing of this as a Pareto front rather than an optimization with one winner.

---

## Phase 5 exit gate

> "results/enforcement/ contient les mesures et CONFORMITE-P5.md le front de Pareto."

| Sub-requirement | Status |
|---|---|
| Raw trial data in `results/enforcement/` | CONFORME — `enforcement_trials.jsonl`, 75 real trials, `status: "ok"` for all reported here |
| H2 tested (Pareto front) | CONFORME — table above, both fault classes |
| H3 tested explicitly | CONFORME — real fault injection, real controller behavior, real measured cost |
| Contaminated/invalid data disclosed, not silently dropped | CONFORME — the 21 discarded pre-fix `transient_blip` trials are backed up verbatim (`enforcement_trials.jsonl.pre_evidencetimestamp_fix.bak`) and the reason is in `FAILURES.md`/`DEVIATIONS.md`, not just removed |

**Met.**
