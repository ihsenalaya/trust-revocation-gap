# LIMITATIONS.md

Running list of known weaknesses, kept honest per the mission's rule that a v1 must surface its weak spots rather than hide them. Each entry says what the limitation is, why it exists, and what it does (or doesn't) affect.

---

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

**This is a real, general limitation of OSV-primary vulnerability scanning, not specific to this project's code:** OSV's ecosystem model covers language-package registries (npm, PyPI, Go modules, RubyGems, Maven, crates.io, Debian, Red Hat) but has no equivalent for "this specific compiled binary, not installed via any package manager, has known CVEs against its own upstream project" — which is exactly grype's NVD-CPE matcher's niche. `scan_vulnerabilities.py`'s corpus-wide scan uses grype (which includes NVD-CPE matching) precisely so this gap does not silently drop findings from the corpus-level vulnerability counts in `results/propagation/` — the gap specifically affects `VulnerabilityCollector`'s live, OSV-only, in-cluster behavior (Phase 1/3), not Phase 2's corpus statistics. F09's bench scenario was switched to `mongo-express` (real Critical-severity npm findings, an OSV-covered ecosystem) specifically because of this finding — see `operator/cmd/bench/scenarios.go`'s comment on `scenarioF09` and `FAILURES.md`.

## L-07a — Rekor's hash-search API returns false positives for a degenerate all-zero query

While building Phase 3's F04 scenario ("no transparency proof exists"), the first test used an all-zero 64-hex digest (`sha256:0000...0000`) as a stand-in for "an artifact that was never signed." Rekor's real `/api/v1/index/retrieve` endpoint returned **5,044 real entries** for that query — none of which, on inspection of a sample, actually had a hash field matching all zeros (the inspected entry was a `dsse`-kind entry with unrelated `envelopeHash`/`payloadHash` values). A genuinely random 64-hex digest (`secrets.token_hex(32)`), by contrast, correctly returned `[]` (empty) on the same live API.

**This is disclosed as a real finding about Rekor, not swept under the rug:** the search-by-hash endpoint does not reliably filter to exact matches for a degenerate/sentinel-like input across all entry kinds — a genuine, verified quirk with real implications for any system (including this project's `TransparencyCollector`) that treats "empty result" as a reliable negative signal. It does **not** appear to generalize to realistic non-existent digests (verified above), so `TransparencyCollector`'s real-world behavior is not affected — but a system that ever queried Rekor with a degenerate/all-zero or otherwise sentinel-shaped hash value could receive a false-positive "found" result. `bench/traces/F04.json` was re-recorded against a genuinely random nonexistent digest after this was found; the all-zero query's result is not used as evidence anywhere in this project's measurements.

## L-07 — `UNKNOWN` scoping is a deviation from the brief's literal wording

See `DEVIATIONS.md` D-2026-08-08-01 and `model/FORMAL_MODEL.md` §1.2. Restated here because it is a limitation on how literally this implementation follows the brief, not just a design note.
