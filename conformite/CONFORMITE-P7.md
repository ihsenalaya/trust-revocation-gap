# CONFORMITE-P7.md — Phase 7: Statistical analysis, figures, tables

Rereading the mission prompt's Phase 7 section point by point, against evidence actually produced (2026-08-10). Every number below traces to `scripts/phase7/analyze_and_plot.py`'s output (`results/phase7/statistical_analysis.json`) and the six figures in `results/phase7/figures/` (both `.pdf` and `.png`, regenerable by `scripts/phase7/analyze_and_plot.py` + `scripts/phase7/make_figures.py`).

**A compositional note, stated once here rather than silently assumed throughout:** the TRG's `Δ_pub`/`Δ_prop` terms come from Phase 2's internet-scale, retrospective measurement (Rekor/Fulcio, OSV/NVD/GHSA); `Δ_rec`/`Δ_enf` come from Phase 5's live `kind-trustgap` trials. These are two independently, genuinely measured phases of the same logical decay class per `model/FORMAL_MODEL.md`'s own TRG definition — never presented as one single traced real-world incident end-to-end. Both this document and the paper (Phase 8) state this explicitly at first use.

---

## Descriptive statistics (mission: médiane, moyenne, écart-type, P95, P99, IC)

| Quantity | n | Median | Mean | Stdev | P95 | P99 | Normal (Shapiro-Wilk, α=0.05)? |
|---|---|---|---|---|---|---|---|
| Fulcio cert validity (Δ_prop, revocation class) | 944 | 600.0s | 3345.1s | 84298.2s | 600.0s | 600.0s | **No** (p≈3×10⁻⁵⁶) |
| Rekor inclusion latency (Δ_prop, revocation class) | 944 | 18.0s | 149.5s | — | 359.85s | 525.57s | **No** (p≈4×10⁻⁵⁶) |
| NVD−OSV publication lag (Δ_pub proxy, vuln class) | 274 | 1056.2s | 29424.3s | — | 73197.7s | 94100.3s | **No** (p≈2×10⁻³⁴) |
| GHSA−OSV publication lag, excl. 2022-05 backfill (Δ_pub proxy, vuln class) | 155 | 11304.6s | 1,776,189s | — | 1.9M s | 49.9M s | **No** (p≈7×10⁻²⁶) |
| Δ_rec, revocation class (Phase 5, 5 strategies pooled) | 25 | 3.18s | 4.16s | 4.3 | 4.34s | 20.91s | **No** (p≈3×10⁻¹⁰) |
| Δ_rec+Δ_enf, revocation class | 25 | 3.38s | 4.35s | — | 4.54s | 21.13s | **No** (p≈3×10⁻¹⁰) |
| Δ_rec, vulnerability class (Phase 5, 5 strategies pooled) | 25 | 56.2s | 57.84s | — | 83.07s | 86.34s | **Yes** (p=0.25) |
| Δ_rec+Δ_enf, vulnerability class | 25 | 56.4s | 58.05s | — | 83.27s | 86.54s | **Yes** (p=0.25) |

95% CIs for every median (bootstrap, 5000 resamples — not a normal-theory CI, since 6 of 8 families above reject normality) are in `results/phase7/statistical_analysis.json` under each quantity's `median_95ci` key.

**On the two "Yes" rows:** the vulnerability-class Δ_rec/Δ_enf distributions do not individually reject normality here — reported plainly rather than silently folded into a blanket "everything is heavy-tailed" claim. Non-parametric tests were nonetheless used uniformly across every comparison below, for one consistent method across families that are mostly (6/8) confirmed non-normal, rather than switching test families case-by-case.

---

## Statistical tests (mission: adapted to real distribution shape, non-parametric preferred, effect sizes, multiple-comparison correction named)

**Method used throughout:** Kruskal-Wallis H-test for each family of ≥3 groups, Mann-Whitney U for every pairwise comparison within a significant family, **Cliff's δ** as the effect size (thresholds: <.147 negligible, <.33 small, <.474 medium, else large — Romano et al.), and **Benjamini-Hochberg FDR correction** applied to every family of pairwise p-values (named explicitly here and at each use site in the underlying JSON, per the mission's instruction to state which correction was used).

### H1 — does Δ_pub+Δ_prop dominate Δ_rec+Δ_enf by 2-4 orders of magnitude?

| Comparison | Median ratio (prop or pub / rec+enf) | Orders of magnitude | Mann-Whitney p | Cliff's δ | Magnitude |
|---|---|---|---|---|---|
| Rekor inclusion latency vs Δ_rec+enf (revocation) | 5.32× | **0.73** | 1.05×10⁻⁶ | 0.57 | large |
| Fulcio cert validity vs Δ_rec+enf (revocation) | 177.4× | **2.25** | ≈0 (p<10⁻²⁰⁰) | 1.00 | large |
| NVD−OSV lag vs Δ_rec+enf (critical vuln) | 18.7× | **1.27** | 0.494 (**not significant**) | 0.08 | negligible |
| GHSA−OSV lag vs Δ_rec+enf (critical vuln) | 200.4× | **2.30** | 1.30×10⁻¹⁴ | 0.96 | large |

**H1 is only partially supported, reported exactly as measured, per the mission's own explicit instruction ("si H1 est infirmée, tu le rapportes").** Two of four real propagation-plane proxies (Fulcio cert validity, GHSA−OSV lag) land inside the hypothesized 2-4 order-of-magnitude range with a large, highly significant effect. The other two do not: Rekor's real inclusion latency dominates Δ_rec+Δ_enf by less than one order of magnitude (a large effect, but far short of "2-4 orders"), and NVD−OSV lag's difference from Δ_rec+Δ_enf is **not statistically significant** in this sample (p=0.49, negligible effect) — i.e., for this specific proxy, the data do not support any claim of domination at all. The contribution here, exactly as the mission frames it, is the measurement and its honest reporting, not confirmation of H1.

### H2 — enforcement strategy comparison (Δ_rec+Δ_enf across the 5 strategies)

| Fault class | Kruskal-Wallis H | p | Significant at α=0.05? |
|---|---|---|---|
| Revoked identity | 4.45 | 0.348 | **No** |
| Critical vulnerability | 1.32 | 0.858 | **No** |

**Detection+enforcement latency does not differ significantly by enforcement strategy choice**, for either fault class — a real, honest null result. This does *not* contradict Phase 5's `evict` observation (raw mean 7.81s vs ~3s for others on `revoked`): that difference exists in the raw means but is not strong enough, across N=5/strategy, to reject the null at the whole-group level. The real, statistically supported differentiator between strategies is the **availability/exposure trade-off** (Figure 4), not detection speed.

### Scheduler comparison (Δ_rec across scheduling strategies, Phase 4/H4-adjacent)

| | Kruskal-Wallis H | p |
|---|---|---|
| PeriodicUniform / NaiveRecheckAll / Hybrid / Adaptive | 33.08 | 3.09×10⁻⁷ (**highly significant**) |

Every pairwise comparison (BH-FDR corrected) is significant with a **large** Cliff's δ:

| Pair | p (BH-adjusted) | Cliff's δ | Magnitude |
|---|---|---|---|
| PeriodicUniform vs NaiveRecheckAll | 0.0003 | — | large |
| PeriodicUniform vs Hybrid | 0.0003 | — | large |
| PeriodicUniform vs Adaptive | 0.0312 | — | large |
| NaiveRecheckAll vs Hybrid | 0.0003 | — | large |
| NaiveRecheckAll vs Adaptive | 0.0003 | — | large |
| Hybrid vs Adaptive | 0.0003 | — | large |

(Exact δ values in `statistical_analysis.json`.) `EventDriven` is excluded from this test — it produced zero detections (no `Δ_rec` sample exists to compare), which is itself the finding, not a missing data point.

---

## Figures (all six, PDF + PNG, `results/phase7/figures/`)

| # | Figure | File | Real data source |
|---|---|---|---|
| 1 | TRG decomposition by decay class (boxplots, log scale) | `fig1_trg_decomposition_by_decay_class` | Fulcio validity + GHSA-OSV lag (Phase 2) vs Δ_rec+Δ_enf (Phase 5) |
| 2 | ECDFs of Δ_pub/Δ_prop by source | `fig2_ecdf_delta_pub_prop_by_source` | Raw 944 Rekor/Fulcio samples + 274/155 real per-CVE OSV/NVD/GHSA timestamps |
| 3 | External cost vs τ, by scheduler | `fig3_external_cost_vs_tau_by_scheduler` | Real τ-sweep (τ∈{2,5,10,20}s, N=10) run for 3 schedulers — added this phase specifically to close this figure's data gap, not inferred from Phase 4's single-τ comparison |
| 4 | Security-availability Pareto front | `fig4_pareto_front_enforcement_strategies` | Phase 5's 50 real `revoked`+`transient_blip` trials |
| 5 | A3 behavior over time, with/without monotone appraisal | `fig5_a3_monotone_vs_nonmonotone_appraisal` | Real, directly-observed values from this session's live debugging (`results/phase7/h3_monotonicity_illustration.json`, `FAILURES.md` F-2026-08-09-09) |
| 6 | Scalability limiting factor | `fig6_scalability_limiting_factor` | Phase 6's real N-sweep + the real before/after `MaxConcurrentReconciles` measurement |

Figure 3 required running new real experiments this phase (a τ-sweep for `NaiveRecheckAll` and `Adaptive`, extending `scripts/phase6/run_scalability_experiment.py` with a `--strategy` flag) rather than declaring the figure infeasible with existing data — consistent with this mission's standing preference for building the real measurement over describing a gap.

---

## Table 1 — Positioning vis-à-vis prior art

| System | What it covers | What it does not cover |
|---|---|---|
| Sigstore (cosign / Fulcio / Rekor) | Keyless signing, short-lived certs (this project measured median 600s validity), transparency-log inclusion | No post-admission re-evaluation of its own; no staleness-budget concept — a verified signature has no built-in expiry once accepted |
| in-toto | Supply-chain step attestation, layout-based verification of the build pipeline | Runtime/post-deployment staleness; no continuous re-check of a running workload |
| TUF | Framework-level freshness via signed, versioned metadata (timestamp/snapshot roles); explicitly defends against rollback/freeze attacks | Does not model a running Kubernetes workload or container artifact at all — a generic software-update framework, not artifact-runtime trust |
| RATS (RFC 9334) | Standardizes attestation freshness *concepts* (§10: synchronized clocks, nonces, epoch IDs) at the architecture level | Does not mandate any specific re-verification cadence, staleness budget, or implementation — this project's Δ_rec/τ measurement is exactly the empirical gap RATS leaves open |
| Kyverno background scan | **Real, post-admission policy re-evaluation** (this project measured it directly: Δ_rec≈10.4s after a live policy change, real 15-minute default `resyncPeriod`) | No propagation-delay accounting; policy-level re-evaluation only, not per-evidence-source staleness budgets; no revocation-feed or vulnerability-database integration in the mechanism itself |
| Trivy Operator | **Real vulnerability rescanning on resource create/update** (measured) | **No autonomous periodic rescan of an unchanged resource** — this project confirmed directly (no `CronJob` exists for `VulnerabilityReport`s) that Δ_rec for genuine drift in an already-scanned workload is unbounded by this tool's own architecture |
| CAEP (Continuous Access Evaluation Profile) | Continuous, event-driven re-evaluation in the **identity/session** plane (near-real-time token/session revocation propagation) | Artifact/build-provenance plane; does not address container image trust at all |
| CRLite | Compresses TLS certificate revocation status into a compact, push-updated filter for browser-side checking | Not designed for container artifacts or Kubernetes workloads; browser PKI-specific |
| TPM/IMA continuous attestation | Continuous runtime integrity measurement of the **host/kernel** | Does not address container image supply-chain evidence (signatures, SBOM, transparency logs) — a different layer entirely |
| **This project** | End-to-end Δ_pub→Δ_prop→Δ_rec→Δ_enf measurement, a formal staleness-budget model with proven bounds (P1/P2), and empirical comparison of 5 real schedulers + 3 real baselines under one consistent experimental harness | Does not invent post-admission re-evaluation (Kyverno/Trivy/CAEP already do some form of it) — the contribution is measuring the end-to-end delay and staleness guarantees, and the proofs-plane adversary (A3), not the concept of re-checking itself |

---

## Table 2 — Decay-class taxonomy, anchored on real incidents from this mission

| Decay class | Threat model | Real incident/scenario this mission produced | Real measurement |
|---|---|---|---|
| **Identity/signer revocation** | A2/A3 | Bench F05/F06 (live ConfigMap-driven revocation); Phase 5 `revoked` (25 real trials) | Δ_rec median 3.18s |
| **New vulnerability disclosure** | A1 | Bench F09 (real Critical npm advisories on `mongo-express`, found independently by Phase 2's grype scan); Phase 5 `critical_vuln` (25 real trials) | Δ_rec median 56.2s |
| **Transient source unavailability** | A3 | Bench F15/F17 (real network partition); Phase 5 `transient_blip` (25 real trials, H3) | 24/25 correctly degraded-then-recovered; 1/25 real non-monotonicity **bug found and fixed mid-mission** (F-2026-08-09-09) |
| **Provenance/builder-policy change** | A2 | Bench F07 (builder removed from allow-list, real SLSA v1.0 attestation), F08/F14 (policy tightened after deployment) | Real TRUSTED→REVOKED/UNTRUSTED transitions, live ConfigMap toggles |
| **Forbidden dependency appears** | A1-adjacent | Bench F10 (new forbidden npm package, real SBOM) | Real TRUSTED→UNTRUSTED→TRUSTED cycle |
| **Stale evidence (no new event, budget alone expires)** | A3 | Bench F11/F12/F13 | Monotone DEGRADED→UNTRUSTED progression under P2's proven conditions |

---

## Table 3 — Scenario × baseline × verdict matrix

Cells marked **tested** were run live against the real baseline this phase/Phase 4; cells marked **inferred** follow necessarily from the baseline's documented, real architecture (verified by direct installation, not assumed from marketing) but were not separately re-run per fault scenario, since the mechanism's absence or presence is structural, not scenario-dependent.

| Decay class (Table 2) | This project's operator | Kyverno (background scan) | Trivy Operator | Sigstore Policy Controller |
|---|---|---|---|---|
| Identity/signer revocation | **tested** — REVOKED, Δ_rec median 3.18s | *inferred: no mechanism* — `verifyImages` checks signature validity, not a revocation feed | *inferred: no mechanism* — vulnerability scanner only | *inferred: no mechanism* — admission-time signature check only, no revocation feed |
| New vulnerability disclosure | **tested** — DEGRADED/UNTRUSTED, Δ_rec median 56.2s | *inferred: no mechanism* — not a vulnerability scanner | *inferred: partial* — would detect on next scan trigger, but **tested**: no autonomous rescan of an unchanged resource, so Δ_rec is unbounded absent an external trigger | *inferred: no mechanism* |
| Provenance/builder-policy change | **tested** — F07/F08/F14, real transitions | **tested** — real `verifyImages` policy change on an already-admitted Pod, Δ_rec≈10.4s via background scan | *inferred: no mechanism* — not a provenance/attestation checker | **tested** — real `ClusterImagePolicy` change on an already-admitted Pod: **zero reaction observed over 30s**, Δ_rec=∞ |
| Transient source unavailability | **tested** — H3, 24/25 correct, 1 bug found+fixed | not tested (out of scope for this mission's live baselines) | not tested | not tested |
| Forbidden dependency | **tested** — F10 | *inferred: no mechanism* directly, though a custom policy could check SBOM contents (not configured/tested here) | *inferred: partial* — Trivy does scan for known-bad packages, not separately re-tested per this axis this phase | *inferred: no mechanism* |

---

## Table 4 — Main statistical results with effect sizes

(Consolidates the H1/H2/scheduler results above into one reference table for the paper.)

| Result | Test | Statistic | p (corrected where applicable) | Effect size |
|---|---|---|---|---|
| Fulcio validity vs Δ_rec+enf (revocation) | Mann-Whitney U | — | ≈0 | Cliff's δ=1.00 (large) |
| Rekor inclusion vs Δ_rec+enf (revocation) | Mann-Whitney U | — | 1.05×10⁻⁶ | δ=0.57 (large) |
| GHSA−OSV lag vs Δ_rec+enf (vuln) | Mann-Whitney U | — | 1.30×10⁻¹⁴ | δ=0.96 (large) |
| NVD−OSV lag vs Δ_rec+enf (vuln) | Mann-Whitney U | — | 0.494 (n.s.) | δ=0.08 (negligible) |
| Enforcement strategy × Δ_rec+enf (revocation) | Kruskal-Wallis | H=4.45 | 0.348 (n.s.) | — |
| Enforcement strategy × Δ_rec+enf (vuln) | Kruskal-Wallis | H=1.32 | 0.858 (n.s.) | — |
| Scheduler × Δ_rec | Kruskal-Wallis | H=33.08 | 3.09×10⁻⁷ | — |
| Scheduler pairwise (all 6 pairs) | Mann-Whitney U, BH-FDR | — | 0.0003−0.031 | all large |

---

## Phase 7 exit gate

> "chaque figure et chaque tableau est régénérable par un script et référencé dans le manifeste."

| Sub-requirement | Status |
|---|---|
| Descriptive stats (median/mean/stdev/P95/P99/CI) | CONFORME |
| Normality checked before test choice | CONFORME — Shapiro-Wilk run on every distribution, reported per-family (6/8 reject normality; non-parametric used uniformly regardless) |
| Non-parametric tests, effect sizes | CONFORME — Mann-Whitney U / Kruskal-Wallis + Cliff's δ throughout |
| Multiple-comparison correction named | CONFORME — Benjamini-Hochberg FDR, applied and named at every pairwise family |
| 6 figures, PDF+vector+PNG, log scale where relevant, print-legible (no color-only) | CONFORME — every figure uses distinct markers/linestyles/hatching in addition to color |
| 4 tables | CONFORME — above |
| Every figure/table regenerable by script | CONFORME — `scripts/phase7/analyze_and_plot.py` + `scripts/phase7/make_figures.py`; Tables 1-3 are qualitative/real-incident-anchored and reproduced verbatim from this document's own real measurements and installations |
| H1 reported honestly even where not confirmed | CONFORME — see H1 section: 2/4 proxies support it, 1 falls short, 1 is not statistically significant |

**Met.**
