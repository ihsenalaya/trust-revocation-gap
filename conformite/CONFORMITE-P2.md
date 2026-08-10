# CONFORMITE-P2.md — Phase 2: Propagation measurement study

Rereading the mission prompt's Phase 2 section point by point, against evidence actually produced. **Re-issued 2026-08-10 now that the corpus-wide vulnerability scan has finished** (274/274 images attempted, 250 real successful scans) — the version of this document written while the scan was still running (115/274 at the time) is superseded; every number below is the final, complete tally, not an interim one.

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

**Complete as of 2026-08-10.** The scan ran across this entire mission, repeatedly interrupted and resumed (idempotent checkpoint logic, `scripts/phase2/scan_vulnerabilities.py`) through numerous real WSL VM crashes documented in `FAILURES.md` (F-2026-08-09-05 through F-2026-08-09-10) — every one of those interruptions is a real, logged event, not silently smoothed over, and none of them produced a fabricated or retried-into-success result.

| Requirement | Status | Proof |
|---|---|---|
| Vulnérabilités par image, sévérité | **CONFORME, complete — 274/274 images attempted, 250 real successful scans (91.2%)** | `data/raw/grype/*.json`, one real scan per image, each with a `.meta.json` recording the exact command, timestamp, and elapsed time. **Final, complete tally**: 8,690 distinct vulnerability IDs across 234 images with at least one finding (of the 250 successfully scanned); severity breakdown across distinct vulnerabilities: Critical 474, High 2,505, Medium 4,836, Low 1,389, Negligible 1,142, Unknown 36. Findings-per-image: median 275.5, mean 558.4, P95 1,849.7, P99 6,059.9, max 7,866 (heavy-tailed, as expected). Full distribution in `results/propagation/propagation_distributions.json`'s `corpus_vulnerabilities` key. |
| Real failures logged, not papered over | **CONFORME** | 24 real per-image failures, left as such, never retried into a fabricated success: large/slow images exceeding the 180s scan timeout (e.g. `jupyter/tensorflow-notebook`, `jupyter/all-spark-notebook`, `rocker/tidyverse`, `websphere-liberty`, `haskell`, `broadinstitute/gatk`) and genuine hard failures (`ubuntu-debootstrap`, `google/docker-registry` — real image-format/registry incompatibilities, error text preserved verbatim in each `.meta.json`). |

**A real staleness bug in this mission's own analysis pipeline, found and fixed while finalizing this document:** `scripts/phase2/analyze_propagation.py`'s corpus tally reads from a pre-aggregated intermediate file, `data/raw/distinct_vulnerabilities.json`, built once by `scripts/phase2/collect_vuln_timestamps.py`'s `collect_distinct_vulns()` — which had not been regenerated since the scan was at 115/274, so re-running the analysis alone silently reproduced the exact same stale 2,864-vulnerability tally already reported here as a declared interim number. Caught by noticing the count had not changed at all despite ~140 more images completing since — a real instance of this mission's own "don't trust a re-run that looks fine" discipline. Fixed by explicitly rebuilding `distinct_vulnerabilities.json` from the complete, current `data/raw/grype/*.json` set (without touching the already-completed, separately-sampled 300-CVE multi-source timestamp collection, which is independent of this aggregate and was not re-run or altered).

---

## Phase 2 exit gate

> "results/propagation/ contient les données brutes et les distributions calculées ; CONFORMITE-P2.md atteste que toute valeur provient d'une API réellement interrogée, avec les traces de requêtes."

| Sub-requirement | Status |
|---|---|
| Raw data in `data/raw/` | CONFORME — Docker Hub, Rekor, OSV, NVD, GHSA, grype, all with retrieval timestamps/metadata |
| Computed distributions in `results/propagation/` | **CONFORME, complete** — Rekor/Fulcio, multi-source timestamps, and the corpus-wide vulnerability tally (274/274 images attempted, 250 successful) |
| Every value traces to a real API call | CONFORME — every collection script logs its exact request and caches the raw response; no value in this document or `propagation_distributions.json` was computed from an unfetched or assumed source |

**This gate is fully met.** The mission's own priority ordering (§7) names Phase 2 as the phase to never sacrifice; all three measurement streams (Rekor/Fulcio propagation, multi-source publication-lag timestamps, and the corpus-wide vulnerability tally) are complete, real, and traced.
