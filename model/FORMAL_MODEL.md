# FORMAL_MODEL.md — Trust state lattice, appraisal, and detection-latency properties

This document is written to be checked, not admired. Where a proof does not go through unconditionally, the condition under which it does hold is stated explicitly, and the gap is not papered over. §5 records one such gap found while writing this model and how it was resolved.

---

## 1. The trust-state chain

The initial specification called for four ordered trust states plus a fifth, `UNKNOWN`, incomparable to the others. Before formalizing anything else, we check whether that description, taken literally, is a lattice — the model has to be *correct*, not merely stated.

### 1.1 The chain

```
C = { UNTRUSTED, REVOKED, DEGRADED, TRUSTED }
```

ordered by the total (linear) order

```
UNTRUSTED ⊏ REVOKED ⊏ DEGRADED ⊏ TRUSTED
```

A finite chain is trivially a bounded lattice: `meet(x,y) = min(x,y)`, `join(x,y) = max(x,y)`, bottom = `UNTRUSTED`, top = `TRUSTED`. No completion is needed for `C` alone.

**Interpretation of the order.** This is not a "how much do we like this artifact" scale; it is an *enforcement-license* scale, and the placement of `REVOKED` above `UNTRUSTED` rather than below it is the one choice in this ordering that is not self-evident, so it is defended explicitly:

- `UNTRUSTED` is the fail-safe floor: *no* source has ever produced a positive basis for running this artifact (either it was never checked, or a required check produced nothing usable). It is the identity a missing or permanently-failed mandatory collector reduces to (§2.3).
- `REVOKED` means an explicit, source-attested negative determination exists (a signer key revoked at Fulcio, a builder removed from an allow-list, a Rekor entry marking an identity dead) *for an artifact that was validly admitted under evidence that was good at admission time*. It carries strictly more information than `UNTRUSTED` — we know *which* fact stopped being true and *when* — and that provenance is what lets the policy engine choose a differentiated response (e.g. `quarantine`, which preserves the workload for forensics) instead of the blind `evict` that `UNTRUSTED` licenses.
- `DEGRADED` means the evidence is stale or partially conflicting but nothing has been *disproven*.
- `TRUSTED` means fresh, complete, non-conflicting positive evidence.

This is a design decision, not a mathematical necessity, and a reviewer is entitled to disagree with it. The alternative (`REVOKED` below `UNTRUSTED`) collapses the distinction the enforcement engine needs between "never established" and "established, then explicitly withdrawn," which is why it was rejected. This trade-off is restated in `paper/main.tex` §5, not hidden here.

### 1.2 `UNKNOWN` is not a fifth chain element — and here is why

The initial specification calls for `UNKNOWN` "incomparable" to `C`. Taken literally as a fifth poset element with no comparability to any element of `C`, this **breaks the lattice property**: for `T' = C ∪ {UNKNOWN}` to be a lattice, `meet(UNKNOWN, TRUSTED)` and `join(UNKNOWN, UNTRUSTED)` must exist, i.e. some element of `T'` must be `⊑`-below (resp. above) both operands — but by hypothesis `UNKNOWN` is below/above nothing in `C`, and nothing in `C` is below/above `UNKNOWN`. `T'` as literally described is a poset, not a lattice. Writing `⊓` over it without fixing this would be decorative formalism.

Two fixes were considered:

1. **Complete the poset** by adjoining a fresh global bottom `⊥` and top `⊤` distinct from `UNTRUSTED`/`TRUSTED`, so that `UNKNOWN` sits on its own branch between the new `⊥` and `⊤`. This makes `T'' = {⊥, UNTRUSTED, REVOKED, DEGRADED, TRUSTED, ⊤} ∪ {UNKNOWN}` a genuine 6-element bounded lattice (a finite bounded poset in which every pair has *some* upper and lower bound is automatically a lattice). It is mathematically clean but introduces two operational states (`⊥`, `⊤`) with no meaning in the CRD's `status.trustState` field, and no enforcement action maps to them.
2. **Treat `UNKNOWN` as a bootstrap sentinel outside the algebra**, not a value that ever participates in a `⊓`/`⊔` computation.

Fix 2 was chosen, for a security reason, not just parsimony: if `UNKNOWN` were combined with `C`-values under any composition rule that lets it act as an identity for `⊓` (i.e. `UNKNOWN ⊓ x = x`), then by definition of the order induced by a meet (`a ⊑ b ⟺ a⊓b = a`), `UNKNOWN` would be forced to behave as the *top* of the induced order — meaning "no evidence from this collector" would be treated as license equivalent to full trust. That is precisely the failure mode threat A3 (proofs-plane adversary) wants to exploit: silence a collector and inherit `TRUSTED`. So `UNKNOWN` must never be an operand of `⊓`.

**Formal resolution adopted:** `(T, ⊑) := C` (the 4-element chain, §1.1), full stop — this is the only structure that needs to be, and is, a lattice. `UNKNOWN` is a label the implementation attaches to an `ArtifactTrustAssessment` in exactly one situation: no reconciliation has completed yet since the object was created. The very first reconciliation always terminates by writing a value in `C` (a mandatory collector that has never run resolves to `UNTRUSTED`, §2.3) — so `UNKNOWN` is transient by construction and is never read back into `appraise_i` or `⊓`. This is checked mechanically in `operator/internal/trust/lattice_test.go` (`TestUnknownNeverFedBackIntoMeet`).

This is a real, if small, correction to the initial specification's literal wording, disclosed here rather than silently implemented.

---

## 2. Evidence, staleness, and the appraisal function

### 2.1 Per-source evidence stream

Each evidence source `i ∈ {sig, transparency, provenance, sbom, vuln, revocation}` (concretely: cosign/Sigstore signature+identity, Rekor transparency-log inclusion, SLSA/in-toto provenance, SBOM, OSV/NVD vulnerability data, and revocation status) produces a stream of timestamped evidence objects `E_i(t)`, where `E_i(t)` denotes the content of the *most recent successfully retrieved* evidence from source `i` as of wall-clock time `t`. `E_i(t)` is a step function: it only changes value at the instants a fetch from source `i` *succeeds*; a fetch failure never changes `E_i(t)`, it only fails to advance it (§2.4, condition **(I)**).

Each source publishes (or is empirically measured to exhibit) a propagation bound `δ_i`: the maximum real-world time between an event occurring at the source of truth and that event being retrievable through source `i`'s API. `δ_i` is an external property of the source, not of this operator.

`age_i(t) := t − timestamp(E_i(t))`, the age of the most recently retrieved evidence from source `i`.

### 2.2 Appraisal

```
CT(a, t) = ⊓_i appraise_i(E_i(t), age_i(t), P(t))
```

where `appraise_i : Evidence × Duration × Policy → C` maps one source's current evidence, its age, and the currently active policy `P(t)` (thresholds, allow-lists — `P(t)` is itself a step function of policy updates, which is how F14 "policy changed after deployment" is modeled) to a chain value, and `⊓ = min` over `C` (§1.1) combines all configured sources for artifact `a`.

**Required collector convention.** If source `i` is declared mandatory by policy and has never successfully returned evidence for `a`, `appraise_i(·) := UNTRUSTED` by convention (not `UNKNOWN`) — this is what makes `UNKNOWN` transient (§1.2) and is the fail-safe default for "this artifact was never checked by a control we require."

### 2.3 Composition rule for contradictory evidence

Because `⊓ = min` over a total order, the composition rule is exactly: *the single most conservative source wins.* If source `sig` reports `TRUSTED` and source `vuln` reports `DEGRADED` (say, an unpatched medium-severity CVE), the composite is `DEGRADED`. If any mandatory source reports `UNTRUSTED` (including via the never-observed convention above), the composite is `UNTRUSTED` regardless of what every other source says — `UNTRUSTED` is absorbing for `⊓` because it is the bottom of a total order. This is deliberately a security-conservative rule (any single credible objection vetoes trust) and its cost is measured, not assumed: the enforcement experiments' false-degradation rate is exactly the empirical price of this absorbing-bottom design when one source is wrong.

### 2.4 Monotonicity and input-integrity conditions

Two independent conditions on `appraise_i`, both required by the proofs in §3–4:

- **(M) Age-monotonicity:** for fixed `(E_i, P)`, `appraise_i(E_i, age, P)` is non-increasing in `age` with respect to `⊑`. Older evidence can only push the verdict down the chain or leave it unchanged — never up.
- **(I) Input integrity:** a fetch *failure* from source `i` updates only the bookkeeping used to compute `age_i(t)` (it keeps advancing) and never synthesizes a new `E_i(t)` value. Equivalently: `appraise_i` is a pure function of `(E_i, age_i, P)` and never sees the raw success/failure boolean of the most recent fetch attempt directly.

(M) alone does not prevent the flapping bug described in H3 — a naive implementation that treats "fetch failed" itself as evidence of compromise (common instinct: "can't verify ⇒ untrusted") satisfies nothing about age at all; it just short-circuits to `UNTRUSTED` on any transient error and back to `TRUSTED` the instant the same, unchanged, still-good evidence is re-fetched. That is oscillation caused by conflating *unreachability* with *content*. (I) is what rules this out, and it is why §3's non-oscillation property is stated as depending on **(M) ∧ (I)**, not (M) alone — a point made precise here rather than asserted.

### 2.5 Alignment with RFC 9334 §10 (Freshness)

RFC 9334 ("Remote ATtestation procedureS (RATS) Architecture", §10) defines three mechanisms by which a Verifier establishes the freshness of Evidence: §10.1 explicit timekeeping via synchronized clocks and signed timestamps, §10.2 implicit timekeeping via nonces, §10.3 implicit timekeeping via distributed epoch IDs. (Verified against the RFC text directly — not quoted from memory.)

This model uses §10.1's mechanism exclusively: `age_i(t)` is computed from the timestamp embedded in or associated with `E_i`, under an assumption of adequately synchronized clocks between the cluster and each evidence source. It does **not** implement nonce-based (§10.2) or epoch-ID-based (§10.3) freshness, because none of the six evidence sources in §2.1 expose a nonce-challenge or epoch-ID interface to a post-admission verifier in their current public form (Rekor entries and OSV/NVD/GH records are append-only published artifacts, not interactively challenged). This is a scope limitation, not an oversight, and it should be read as: this model's freshness guarantee inherits whatever clock-synchronization error exists between this cluster and each source's publication clock, a term folded into `ε` in §3.

---

## 3. Property P1 (available-source detection bound) — detection bound under a staleness budget

**Named explicitly as the "available-source" property:** this section's bound holds only while source `i` is *reachable and successfully answering fetches* at the scheduled cadence. It says nothing about what happens while `i` is unavailable — that regime is §4's separate property, P2, not a special case of this one. Source availability is stated as its own named precondition (0) below, rather than left implicit in the proof's "that fetch retrieves the post-event evidence" step, so that no reader misses that P1 assumes away exactly the D7 (evidence-source-outage) scenario that §4 exists to handle.

**Statement.** Fix an artifact `a` and a source `i` with propagation bound `δ_i`. Suppose the reconciler's scheduler guarantees a *staleness budget* `τ`: source `i` is re-fetched for `a` at least once in every half-open window of length `τ`, **and each such fetch, while source `i` remains available, succeeds** (condition 0, below). Let `e` be a real-world invalidating event observable through source `i` (e.g. a signer revocation becoming visible in a Rekor/Fulcio query) occurring at time `t₀`. Then the composite state `CT(a, t)` reflects `e` (i.e. drops to a value `⊑` what it would be if `e` had not happened) for all `t ≥ t₀ + δ_i + τ + ε`.

**Proof.** By the propagation bound, `e` is retrievable through source `i`'s API from time `t₀ + δ_i` onward in the worst case. By the staleness budget, the scheduler issues a fetch for source `i` at some time `t_f ≤ (t₀ + δ_i) + τ` (worst case: the last fetch before `t₀+δ_i` happened at the very start of the current `τ`-window, so the next one is due almost a full `τ` later). That fetch retrieves the post-event evidence, updating `E_i` and resetting `age_i ≈ 0`. Let `ε` be the wall-clock time from "fetch issued" to "the resulting `CT(a,·)` value is durably written and, if applicable, the enforcement action for the new state has been dispatched" — i.e. `ε` bundles the collector's own HTTP round-trip, the controller's processing of that reconcile, and (for the enforcement-latency reading of this bound) the time to execute the resulting action. `ε` is **not** a modeling constant; it is an empirical quantity bounded by controller performance under the load present at measurement time, and it is exactly `Δ_rec + Δ_enf` for this event in the TRG decomposition. Combining: the effect of `e` is visible by `t_f + ε ≤ t₀ + δ_i + τ + ε`. ∎

**Conditions this depends on, stated rather than assumed:**

0. **(A) Source availability.** Source `i` is not undergoing a D7-class outage (`literature/TRUST_DECAY_TAXONOMY.md`) during `[t₀, t_f]` — every fetch attempt the scheduler issues against it in that window succeeds. If source `i` is unavailable when a scheduled fetch is due, that fetch does not advance `E_i`, `t_f` as defined in the proof does not exist within the claimed window, and the detection bound above does not apply; §4's P2 governs behavior during exactly this regime instead. P1 and P2 are therefore complementary, not overlapping: P1 bounds detection latency *given* the source answers; P2 bounds *how the composite state must behave* while it does not.
1. The scheduler is *work-conserving with respect to τ* — it does not silently miss the deadline under queue backlog. This is an engineering property of the implementation, not a law of the model; if the controller's work queue saturates (see the scalability experiments), `τ` is violated and this bound no longer holds. The scheduling and scalability experiments measure the empirical rate of `τ`-violation directly rather than assuming it is zero.
2. `ε` is treated as a single bounded constant for the proof's sake, but is in reality a distribution (the propagation measurement's own finding about these delays is that they are heavy-tailed) — the bound above is therefore a *median/typical-case* argument unless `ε` is instantiated with a tail quantile (e.g. P99), in which case the bound holds with correspondingly higher confidence and looser numeric value. `results/` reports the full distribution of measured `ε`, not a single number, precisely so this substitution can be made honestly rather than picking whichever quantile makes the bound look best.
3. This is a **detection** bound, not a containment bound: it says when `CT(a,·)` reflects `e`, not when the running workload stops being affected by whatever `e` represents. The gap between "detected" and "consequence-free" is exactly `Δ_enf` and depends on the chosen enforcement strategy — a `TRUSTED→REVOKED` transition detected instantly still leaves a compromised pod running until an `evict`-class action completes.

---

## 4. Property P2 (evidence-unavailable property) — non-oscillating degradation under transient unavailability

**Named explicitly as the "evidence-unavailable" property, complementing §3's "available-source" property P1.** Where P1 assumes source `i` answers and bounds how fast a real event is detected, P2 assumes the opposite — source `i` is not answering at all — and bounds how the composite state is allowed to behave in that regime. Every real-world D7 event (`literature/TRUST_DECAY_TAXONOMY.md`) falls under this property, not P1.

**Statement.** Suppose (M) and (I) both hold for `appraise_i` (§2.4). Let `[t₁, t₂]` be a maximal interval during which every fetch attempt against source `i` fails (a "transient unavailability"). Then:

(a) For all `t₁ ≤ t < t' ≤ t₂`: `appraise_i(E_i(t'), age_i(t'), P(t')) ⊑ appraise_i(E_i(t), age_i(t), P(t))` — the per-source state is non-increasing throughout the outage.

(b) Any strict increase `appraise_i(t'') ⊐ appraise_i(t)` for `t'' > t₂` occurs only at a `t''` where a fetch has just *succeeded* and produced new evidence content or a re-affirmation of the prior content at low age — i.e. every upward transition is evidence-gated, never merely time-gated.

**Proof.** (a) By (I), a failed fetch does not change `E_i`, so `E_i(t') = E_i(t)` for all `t, t' ∈ [t₁, t₂]`, and `age_i` is non-decreasing on the interval (no successful fetch resets it). By (M), `appraise_i(E_i, ·, P)` is non-increasing in its age argument for fixed `E_i, P` (`P` is held fixed on the interval by the definition of the scenario — a concurrent policy change is a separate, orthogonal event, not part of "transient unavailability"). Composing a fixed non-increasing function of a non-decreasing argument gives a non-increasing sequence. (b) By construction, `appraise_i` depends only on `(E_i, age_i, P)`; the only way `age_i` decreases (the only route to an increase in output, given (M) is non-strict and content is what actually drives increases) is a successful fetch, which by definition supplies new `E_i` content. ∎

**What this rules out, precisely.** It rules out a composite state rising *without new evidence* — the naive bug in H3 (fetch-failure treated as a negative signal, flips back the instant the *same* connectivity resumes) violates (I), not (M): such an implementation lets the raw failure boolean drive the output, so `E_i` is irrelevant to the drop and the "recovery" on reconnection is not gated by any new information — it is gated by nothing, which is exactly the flap. Under (M)∧(I), a dip-and-recover sequence during and after an outage is *not* forbidden — it is the correct behavior when the source genuinely still holds good evidence — but it can only recover because fresh, re-confirming evidence was actually fetched, never merely because time passed or connectivity returned. This is the precise, checkable content of "an appraisal function monotone on evidence age suppresses the oscillation," and it required separating out (I) to be true, since (M) by itself is insufficient (a fact an informal statement of H3 easily glosses over).

**Limit of this property.** P2 says nothing about `⊓` across *multiple* sources when policy `P` itself changes concurrently (F14), nor about the composite oscillating because a *different* source's state changes while source `i`'s is stable — those are real, separate scenarios exercised by the fault bench (F16–F19) empirically rather than covered by this proof.

### 4.1 Corollary P2' — a required lower bound on degradation (liveness, not just safety)

P2 as stated is a *safety* property: it says the state never rises without new evidence, but says nothing about whether it is ever *required* to fall. A natural question is therefore: when must the controller transition to `DEGRADED` during an outage? P2 alone does not answer that; the corollary below does.

**Statement.** Let `P(t)` fix a `DegradedCeiling` threshold `d` for source `i` (per-source, from `operator/internal/trust/appraisal.go`'s `StalenessPolicy`, which deterministically caps `appraise_i` at `DEGRADED` once `age_i(t) ≥ d`). Let `[t₁, t₂]` be a transient-unavailability interval as in P2, with `t₂ − t₁ > d` (the outage outlasts the ceiling), and suppose no policy change occurs on `[t₁, t₂]`. Then for every `t` with `t₁ + d ≤ t ≤ t₂`: `appraise_i(E_i(t), age_i(t), P(t)) ⊑ DEGRADED`.

**Proof.** By (I), no fetch succeeds on `[t₁, t₂]`, so `age_i` increases at wall-clock rate from whatever value it held at `t₁` — in particular `age_i(t) ≥ t − t₁ ≥ d` for every `t ≥ t₁ + d` within the interval (using `age_i(t₁) ≥ 0`). `appraise_i`'s deterministic ceiling rule caps its output at `DEGRADED` whenever its age argument is `≥ d`, regardless of `E_i`'s content. Hence `appraise_i(·) ⊑ DEGRADED` throughout `[t₁ + d, t₂]`. ∎

**What this adds over P2 alone.** P2 rules out the state rising during the outage; P2' additionally *requires* it to have fallen to `DEGRADED`-or-below by a specific, named deadline (`t₁ + d`) rather than leaving "eventually degrades" unquantified. Composed with `⊓` (§2.3, `UNTRUSTED`-absorbing), if source `i` is mandatory the *composite* `CT(a,·)` is likewise `⊑ DEGRADED` from `t₁ + d` onward, which is the property a reviewer asking "does silence ever actually get flagged, or can the operator just never notice" is really asking for. This corollary is mechanically checked by `TestP2PrimeReachesDegradedByCeiling` in `operator/internal/trust/appraisal_test.go`: 20,000 randomly generated `(verdict, policy, outage-length ≥ DegradedCeiling)` triples with zero successful fetches, asserting the appraised state is always `⊑ DEGRADED` by the deadline. No counterexample found.

---

## 5. Mechanical verification (property-based tests, not proofs)

`operator/internal/trust/lattice_test.go` and `operator/internal/trust/appraisal_test.go` use `testing/quick` to generate random evidence-and-outage sequences and check, as consistency checks (explicitly not proofs of P1/P2 — they cannot prove a universally quantified statement, only fail to find a counterexample):

- lattice axioms (commutativity, associativity, idempotence, absorption) hold for `⊓/⊔` over `C`;
- the reference `appraise_i` implementation satisfies (M) and (I) by construction, checked by generating `(E, age, P)` triples and confirming non-increase under age-only perturbation, and confirming outage-simulated sequences never change `E_i` internally;
- P1's numeric bound holds on simulated event traces with injected `δ_i`, `τ`, and measured `ε` from a synthetic scheduler;
- P2's non-oscillation holds on simulated outage traces of random duration and random (fixed) evidence content;
- P2' (§4.1) holds: the appraised state has reached `⊑ DEGRADED` by `DegradedCeiling` into an unbroken outage, for randomly generated policies and outage lengths (`TestP2PrimeReachesDegradedByCeiling`).

These checks are reported as "no counterexample found in N generated cases," never as "proven."

---

## 6. Known gaps, stated rather than hidden

- §1.2's resolution (dropping `UNKNOWN` out of the algebra) is a deviation from a literal five-element description, made for a stated security reason. A reviewer could reasonably ask for the 6-element completion (§1.2, option 1) instead; that is a design alternative, not a correctness bug.
- P1's `ε` term is a placeholder for a measured, heavy-tailed distribution (§3, condition 2) — the bound is only as strong as whichever quantile of `ε` is substituted, and the paper must say which quantile it uses wherever P1 is invoked numerically.
- Neither P1 nor P2 says anything about the interaction between *concurrent* policy changes and staleness (F14 combined with F09–F13) — that combination is exercised only empirically (fault bench), not proven.
- This model treats each source `i` as independent for the purposes of `⊓`; it does not model correlated failure of multiple sources (e.g. Rekor and Fulcio sharing infrastructure) — the inter-source disagreement measurement is the empirical check on how independent these sources actually are in practice.
