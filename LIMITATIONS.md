# LIMITATIONS.md

Running list of known weaknesses, kept honest per the mission's rule that a v1 must surface its weak spots rather than hide them. Each entry says what the limitation is, why it exists, and what it does (or doesn't) affect.

---

## L-01 — No NVD API key in this environment

`VulnerabilityCollector` runs OSV-only here (see `CAPABILITIES.md` §3, §6). The NVD-enrichment code path exists (`nvdKeyAvailable()` in `operator/internal/collector/vulnerability.go`) but is never exercised in this deployment. Any NVD-derived figure in Phase 2 either comes from a host where a key was configured, or is declared `NOT_RUN`.

## L-02 — `cosign` stderr string-matching is CLI-version-fragile

`looksLikeNoSignatureFound` (`operator/internal/collector/collector.go`) distinguishes "no signature found" from a transport error by matching substrings in cosign's stderr. This is inherently coupled to the exact cosign release (`v3.1.3`, pinned in `CAPABILITIES.md`). A cosign upgrade could silently change this text and turn a real negative result into a misclassified transport error (or vice versa). Mitigation: `RUNBOOK.md` pins the cosign version and this file should be re-checked against real output on any upgrade.

## L-03 — Builder allow-list is not yet extracted from provenance attestations

`ProvenanceCollector` (`operator/internal/collector/provenance.go`) records only presence/absence of a verifiable SLSA attestation. It does not parse the attestation payload to extract and policy-check the builder identity against an allow-list. This means F07 ("builder removed from allow-list") is not yet a distinct, provenance-collector-detected signal in v1 — it is a Phase 3 fault-bench task to close, tracked there rather than silently assumed done.

## L-04 — Revocation is policy-plane, not an external feed

`RevocationCollector` checks a cluster-local `ConfigMap` (`trustgap-revoked-identities`), not a public "is this identity revoked" API — because no such API exists among the mission's mandated sources. This is a deliberate modeling choice (`model/FORMAL_MODEL.md` §2.1, `DEVIATIONS.md` is silent here because this was never specified otherwise by the brief), not a workaround, but it does mean the fault bench (F05/F06/F07) drives revocation by editing that ConfigMap rather than by an external signal arriving on its own — an important distinction for anyone reading the fault bench's traces.

## L-05 — Evidence state is not durable across an operator restart mid-reconcile

The controller reconstructs each source's prior evidence from `status.SourceStates` on every reconcile (see `operator/internal/controller/artifacttrustassessment_controller.go`), which is correct across restarts *for evidence content*. It does not currently persist a Kubernetes Event history beyond the single most recent `LastTransition` in `status` — full transition history for measurement is read from the cluster's Event stream, which itself has a finite retention window (`--event-ttl`, default 1h upstream). Phase 2/3 measurement tooling must capture events as they are emitted (`bench/` traces), not rely on querying old Events after the fact.

## L-06 — Shared-host resource contention (see also `CAPABILITIES.md` §2, §6)

This machine runs other, unrelated kind clusters and is at 7.1GB total RAM. Any Phase 4/5/6 timing number produced while those clusters are also running is contaminated; the protocol agreed with the user is to stop them before a measurement run and restart afterward, and any run where that didn't happen will say so explicitly next to the numbers it produced.

## L-07 — `UNKNOWN` scoping is a deviation from the brief's literal wording

See `DEVIATIONS.md` D-2026-08-08-01 and `model/FORMAL_MODEL.md` §1.2. Restated here because it is a limitation on how literally this implementation follows the brief, not just a design note.
