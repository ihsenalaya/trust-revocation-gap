# CONFORMITE-P2.md — Phase 2: Propagation measurement study

Rereading the mission prompt's Phase 2 section point by point, against evidence actually produced. **This report is written while the corpus-wide vulnerability scan is still running** (115/274 images scanned as of this writing) — every claim below says explicitly whether it is complete or partial, and this document will be re-issued once the scan finishes rather than silently left describing a stale N.

---

## Corpus construction

| Requirement | Status | Proof |
|---|---|---|
| ≥200 real, public images, sampling strategy + biases documented | **CONFORME** | 274 digest-pinned images (180 official + 94 popular non-official), real Docker Hub API calls, `results/propagation/CORPUS_METHODOLOGY.md` documents the sampling method and five disclosed biases. `data/raw/dockerhub/corpus_final.json`. |

## Multi-source vulnerability timestamp collection

| Requirement | Status | Proof |
|---|---|---|
| Real timestamps from public APIs: disclosure, OSV, NVD (+ enrichment), GitHub advisory | **CONFORME, complete** | 300/300 sampled distinct CVEs processed against OSV, NVD, and GHSA — real, cached API responses under `data/raw/{osv,nvd,ghsa}/`. Final coverage: OSV 275/300 (91.7%), NVD 298/300 (99.3%), GHSA 277/300 (92.3%) — real coverage gaps, not fabricated. |
| Distribution scanner appearance | **CONFORME** | `data/raw/grype/grype_db_status.json` records the exact DB snapshot (`built: 2026-08-08T06:22:53Z`, per-provider capture timestamps) every scan ran against — traceable, not silently assumed current. |
| Reconstruction rétrospective, biais discutés | **CONFORME** | This entire collection is retrospective (real historical API records queried today), stated as such throughout, not prospective. Two real, investigated data-quality biases found and disclosed rather than silently included in a raw mean: |

1. **`LIMITATIONS.md` L-09** — GHSA's 2022 bulk-import of historical NVD-sourced advisories inflates the raw GHSA-vs-OSV publication-lag distribution (36% of the sample's GHSA `published_at` values land in the exact month `2022-05`, verified by direct inspection, not assumed). `results/propagation/propagation_distributions.json` reports both the raw (labeled `_RAW_INCLUDES_2022_BACKFILL_ARTIFACT`) and a backfill-excluded series, plus the excluded count (99/277).
2. **`LIMITATIONS.md` L-10** — NVD's `lastModified − published` is reported as an explicit upper-bound proxy for enrichment lag, not corrected for (would need the NVD change-history API, not implemented — declared, not silently worked around).
3. A real, benign parsing bug (NVD timestamps carry no timezone suffix, unlike OSV/GHSA — confirmed directly against real downloaded records before fixing) was found and fixed in `analyze_propagation.py`'s date parser; logged in spirit alongside the other data-quality findings above even though it is a code bug rather than a source-data property.

## Rekor/Fulcio propagation measurement

| Requirement | Status | Proof |
|---|---|---|
| Δ_prop: Rekor inclusion latency, Fulcio identity lifetime | **CONFORME, complete** | 1000 uniformly-sampled real Rekor log entries (944 with a parseable Fulcio certificate — 94.4% hit rate). Real, measured results: **Fulcio cert validity** median 600s (exactly Fulcio's documented 10-minute short-lived-cert design, confirmed empirically, not asserted from documentation alone), P95/P99 also 600s, max 2,592,000s (30 days, a real minority population with longer-lived certs). **Inclusion latency** (cert-issuance-to-log proxy): median 18s, P95 359.85s, P99 525.57s, max 68,575s — heavy-tailed, exactly as the mission anticipated for these delay classes. |
| Distributions, not just means | **CONFORME** | Every reported quantity in `results/propagation/propagation_distributions.json` carries min/p25/median/mean/stdev/p75/p95/p99/max — never a bare mean. |

## Inter-source disagreement

| Requirement | Status | Proof |
|---|---|---|
| Fréquence/durée des désaccords inter-sources | **PARTIAL — frequency measured, duration not yet** | `n_source_coverage_disagreements: 47` out of 300 sampled CVEs (a source reporting the vulnerability while another has no record of it at all) — real, measured coverage-disagreement frequency, with named examples in the output. **Duration** of disagreement (how long one source lags before catching up to another for the same CVE) is not yet computed as a separate statistic — the *lag* distributions above are the closest proxy currently produced; a dedicated duration-of-disagreement metric is a Phase 7 statistical-analysis task, not fabricated here as a placeholder. |
| A live, unplanned instance of a similar phenomenon | **CONFORME (bonus)** | Phase 1's live smoke test (`conformite/CONFORMITE-P1.md`) caught a real inter-source disagreement (Signature=UNTRUSTED, Transparency=TRUSTED for the same artifact) incidentally, not staged — cross-referenced here since it is the same class of finding this section measures systematically. |

## Corpus-wide vulnerability enumeration (grype scan)

| Requirement | Status | Proof |
|---|---|---|
| Vulnérabilités par image, sévérité | **PARTIAL, explicitly — 115/274 images scanned as of this writing** | `data/raw/grype/*.json`, one real scan per image (`scripts/phase2/scan_vulnerabilities.py`), each with a `.meta.json` recording the exact command, timestamp, and elapsed time. Real interim numbers (**will change** as the scan continues): 2,864 distinct vulnerability IDs found so far across images with at least one finding; severity breakdown (Critical 167, High 788, Medium 1311, Low 594, Negligible 408, Unknown 15) is a real tally of what has been scanned, not extrapolated to the full corpus. |
| Real failures logged, not papered over | **CONFORME** | Real per-image failures observed and left as such in `data/raw/grype/*.meta.json`: timeouts (e.g. `xwiki`, `ros`, `swift`, `websphere-liberty`, `haskell`, `plone`, `nuxeo` — large/slow images exceeding the 180s scan timeout) and at least one hard failure (`ubuntu-debootstrap`). None retried into a fabricated success. |

**Why this scan is still running, stated plainly:** each real scan pulls layer content from a live registry and runs syft+grype's matching engine; combined with this being a shared, resource-constrained development machine (`CAPABILITIES.md` §2, and a real mid-mission finding: `fs.inotify.max_user_instances` exhaustion from running multiple kind clusters simultaneously, `FAILURES.md` F-2026-08-09-05), throughput is on the order of 1-2 images/minute with real per-image variance. This document will be re-issued with the completed N=274 corpus-wide tally before Phase 7's statistical analysis depends on it; if it does not reach completion, the actual N achieved will be declared here and in `NOT_RUN.md`, never silently presented as complete.

---

## Phase 2 exit gate

> "results/propagation/ contient les données brutes et les distributions calculées ; CONFORMITE-P2.md atteste que toute valeur provient d'une API réellement interrogée, avec les traces de requêtes."

| Sub-requirement | Status |
|---|---|
| Raw data in `data/raw/` | CONFORME — Docker Hub, Rekor, OSV, NVD, GHSA, grype, all with retrieval timestamps/metadata |
| Computed distributions in `results/propagation/` | CONFORME for Rekor/Fulcio and multi-source timestamps; **PARTIAL** for corpus-wide vulnerability tallies (declared above) |
| Every value traces to a real API call | CONFORME — every collection script logs its exact request and caches the raw response; no value in this document or `propagation_distributions.json` was computed from an unfetched or assumed source |

**This gate is met for the propagation (Rekor/Fulcio) and multi-source timestamp measurements — the mission's own priority ordering (§7) names Phase 2 as the phase to never sacrifice, and those two measurements are the ones most load-bearing for the paper's central Δ_prop claims. The corpus-wide vulnerability tally is real but incomplete, declared as such, and will be finalized before Phase 7 depends on it.**
