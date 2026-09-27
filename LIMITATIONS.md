# LIMITATIONS.md

Running list of known weaknesses, kept honest per the mission's rule that a v1 must surface its weak spots rather than hide them. Each entry says what the limitation is, why it exists, and what it does (or doesn't) affect.

---

## L-09 — GHSA's 2022 bulk-import of historical advisories inflates the GHSA-vs-OSV publication-lag distribution

`results/propagation/propagation_distributions.json`'s `ghsa_minus_osv_publication_lag_seconds` has an extreme right tail (mean ≈ 456 days, max ≈ 15 years) that is **not** real detection latency. Investigated directly rather than reported blindly: of 277 sampled CVEs with a resolved GHSA `published_at`, **99 (36%)** carry the exact month `2022-05` — a sharp, real spike, not a smooth distribution. Cross-checked against the top 5 largest lags: each is a real CVE from 2007–2016 whose matched GHSA advisory (`cve_id` field confirmed to match exactly, ruling out a mismatched-advisory bug) has `published_at` in May 2022 — consistent with GitHub's known 2022 mass-import of historical NVD-sourced CVEs into the GHSA database. For these advisories, `published_at` reflects **when GHSA's database was populated with that record**, not when the vulnerability was actually first disclosed anywhere — an artifact of GHSA's own history, not a measurement of a real propagation delay.

**Consequence for this project's claims:** the `ghsa_minus_osv_publication_lag_seconds` distribution as computed is a mix of (a) genuine post-2022 GHSA publication lag for newer CVEs and (b) a large, artificial spike for pre-2022 CVEs caused by the backfill. Reporting the raw distribution without this caveat would misrepresent GHSA as far slower than OSV than it actually is for CVEs it has tracked contemporaneously. The paper must either (i) report this caveat directly alongside the number, or (ii) segment the analysis by CVE age / by whether `published_at` falls in the `2022-05` spike, and this document records that the raw, uncaveated mean/max are known to be distorted — never to be quoted alone.

## L-10 — NVD's `lastModified - published` is an upper-bound proxy for enrichment lag, not the real thing

`results/propagation/propagation_distributions.json`'s `nvd_enrichment_lag_seconds_lastmodified_minus_published` (median ≈ 3 years across the 300-CVE sample) is real data, correctly computed from real fields, but is a loose proxy: NVD's `lastModified` reflects the **most recent edit for any reason** (a CPE correction, a reference added years later, an unrelated administrative fix), not specifically "when CVSS/CPE enrichment was first completed." For an old CVE (this sample includes several from 2007–2016), `lastModified` can be a recent, unrelated touch decades after real enrichment happened, inflating this metric far beyond genuine enrichment delay. A precise measurement would require NVD's change-history API (`/rest/json/cvehistory/2.0`), which was not implemented in this mission due to time and the same keyless rate-limit constraint already dimensioning Phase 2 (`CAPABILITIES.md` §3, §6) — doubling the NVD call volume for a secondary metric was not judged worth the multi-hour extension to an already rate-limited collection. Reported as an explicit upper-bound proxy, not corrected for, and not to be quoted as "time to enrichment" without this caveat.

## L-01 — No NVD API key in this environment

`VulnerabilityCollector` runs OSV-only here (see `CAPABILITIES.md` §3, §6). The NVD-enrichment code path exists (`nvdKeyAvailable()` in `operator/internal/collector/vulnerability.go`) but is never exercised in this deployment. Any NVD-derived figure in Phase 2 either comes from a host where a key was configured, or is declared `NOT_RUN`.

## L-02 — `cosign` stderr string-matching is CLI-version-fragile

`looksLikeNoSignatureFound` (`operator/internal/collector/collector.go`) distinguishes "no signature found" from a transport error by matching substrings in cosign's stderr. This is inherently coupled to the exact cosign release (`v3.1.3`, pinned in `CAPABILITIES.md`). A cosign upgrade could silently change this text and turn a real negative result into a misclassified transport error (or vice versa). Mitigation: `RUNBOOK.md` pins the cosign version and this file should be re-checked against real output on any upgrade.

## L-04 — Revocation is policy-plane, not an external feed

`RevocationCollector` checks a cluster-local `ConfigMap` (`trustgap-revoked-identities`), not a public "is this identity revoked" API — because no such API exists among the mission's mandated sources. This is a deliberate modeling choice (`model/FORMAL_MODEL.md` §2.1, `DEVIATIONS.md` is silent here because this was never specified otherwise by the brief), not a workaround, but it does mean the fault bench (F05/F06/F07) drives revocation by editing that ConfigMap rather than by an external signal arriving on its own — an important distinction for anyone reading the fault bench's traces.

## L-05 — Evidence state is not durable across an operator restart mid-reconcile

The controller reconstructs each source's prior evidence from `status.SourceStates` on every reconcile (see `operator/internal/controller/artifacttrustassessment_controller.go`), which is correct across restarts *for evidence content*. It does not currently persist a Kubernetes Event history beyond the single most recent `LastTransition` in `status` — full transition history for measurement is read from the cluster's Event stream, which itself has a finite retention window (`--event-ttl`, default 1h upstream). Phase 2/3 measurement tooling must capture events as they are emitted (`bench/` traces), not rely on querying old Events after the fact.

## L-06 — Shared-host resource contention (see also `CAPABILITIES.md` §2, §6)

This machine runs other, unrelated kind clusters and is at 7.1GB total RAM. Any Phase 4/5/6 timing number produced while those clusters are also running is contaminated; the protocol agreed with the user is to stop them before a measurement run and restart afterward, and any run where that didn't happen will say so explicitly next to the numbers it produced.

## L-08 — OSV has no ecosystem coverage for generic "binary"-type packages (real, empirically found)

While building Phase 3's F09 scenario, `VulnerabilityCollector` was first pointed at `docker.io/library/busybox`, which Phase 2's real `grype` scan independently found genuine High-severity CVEs for (e.g. `CVE-2026-38754`, NVD-CPE-matched). `VulnerabilityCollector`'s real, live OSV-based check nonetheless returned `TRUSTED` for the same image. This is not a bug: `syft` catalogs busybox's binary as artifact type `"binary"`, and `operator/internal/collector/sbom.go`'s `syftTypeToOSVEcosystem` map has no entry for `"binary"` — by design, an unmapped type is skipped rather than guessed at (see that file's comment). Since no package is ever submitted to OSV for a `"binary"`-typed artifact, OSV is structurally unable to report anything for it, regardless of what CVEs actually apply.

**This is a real, general limitation of OSV-primary vulnerability scanning, not specific to this project's code:** OSV's ecosystem model covers language-package registries (npm, PyPI, Go modules, RubyGems, Maven, crates.io, Debian, Red Hat) but has no equivalent for "this specific compiled binary, not installed via any package manager, has known CVEs against its own upstream project" — which is exactly grype's NVD-CPE matcher's niche. `scan_vulnerabilities.py`'s corpus-wide scan uses grype (which includes NVD-CPE matching) precisely so this gap does not silently drop findings from the corpus-level vulnerability counts in `results/propagation/` — the gap specifically affects `VulnerabilityCollector`'s live, OSV-only, in-cluster behavior (Phase 1/3), not Phase 2's corpus statistics. F09's bench scenario was switched to `mongo-express` (real Critical-severity npm findings, an OSV-covered ecosystem) specifically because of this finding — see `operator/cmd/bench/scenarios.go`'s comment on `scenarioF09`. The original session failure log is not part of this archive.

## L-07a — Rekor's hash-search API returns false positives for a degenerate all-zero query

While building Phase 3's F04 scenario ("no transparency proof exists"), the first test used an all-zero 64-hex digest (`sha256:0000...0000`) as a stand-in for "an artifact that was never signed." Rekor's real `/api/v1/index/retrieve` endpoint returned **5,044 real entries** for that query — none of which, on inspection of a sample, actually had a hash field matching all zeros (the inspected entry was a `dsse`-kind entry with unrelated `envelopeHash`/`payloadHash` values). A genuinely random 64-hex digest (`secrets.token_hex(32)`), by contrast, correctly returned `[]` (empty) on the same live API.

**This is disclosed as a real finding about Rekor, not swept under the rug:** the search-by-hash endpoint does not reliably filter to exact matches for a degenerate/sentinel-like input across all entry kinds — a genuine, verified quirk with real implications for any system (including this project's `TransparencyCollector`) that treats "empty result" as a reliable negative signal. It does **not** appear to generalize to realistic non-existent digests (verified above), so `TransparencyCollector`'s real-world behavior is not affected — but a system that ever queried Rekor with a degenerate/all-zero or otherwise sentinel-shaped hash value could receive a false-positive "found" result. `bench/traces/F04.json` was re-recorded against a genuinely random nonexistent digest after this was found; the all-zero query's result is not used as evidence anywhere in this project's measurements.

## L-07 — `UNKNOWN` scoping is a deviation from the brief's literal wording

See `DEVIATIONS.md` D-2026-08-08-01 and `model/FORMAL_MODEL.md` §1.2. Restated here because it is a limitation on how literally this implementation follows the brief, not just a design note.


## September 2026 termination supplement

The archived `trg-v5-termination` observations are exploratory and separate
from the manuscript's `trg-v4-final` campaign. The corrected default profile
was collected as a later block, and two recorded UTC stability windows fall
below the configured one second without saved monotonic durations to resolve
the discrepancy. API Pod absence must not be equated to container-runtime
stop. All raw records, contaminated backups, exclusions and timestamps are
retained; see `results/campaigns/trg-v5-termination/README.md` for the chronology
and limits. Passing its archive validator checks data consistency with these
disclosures, not independent proof of experimental validity.
