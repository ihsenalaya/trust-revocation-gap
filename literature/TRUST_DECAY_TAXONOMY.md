# TRUST_DECAY_TAXONOMY.md

Part C of the Q1 repositioning mission. This paper's threat model (Section 4)
already names three *adversary planes* (A1 artifact, A2 identity, A3 proofs).
That is a taxonomy of *where* an attack or fault can originate, not of *what
kind of real-world event* causes a previously-trusted artifact's trust state
to decay. This document adds the second axis: a taxonomy of trust-decay
event classes (D1-D7), each mapped to which TRG term(s) it primarily loads,
which A-plane it belongs to, and — honestly — whether this paper currently
measures it or only asserts it should be measured.

## The seven classes

| # | Class | A-plane | Real-world trigger example | TRG term(s) primarily loaded | Measured in this paper? |
|---|---|---|---|---|---|
| D1 | **Vulnerability disclosure** | A1 (artifact) | A CVE is published against a package already running in a deployed image. | $\Delta_{\mathrm{pub}}$ (source publishes it), $\Delta_{\mathrm{prop}}$ (scanner/DB ingests it) | **Yes.** NVD/OSV/GHSA multi-source timestamp lag proxies $\Delta_{\mathrm{pub}}$ (Section 6); the critical-npm-vulnerability fault class measures $\Delta_{\mathrm{rec}}+\Delta_{\mathrm{enf}}$ directly (Section 8). |
| D2 | **Signer/account compromise** | A2 (identity) | A signing identity (e.g. a CI workflow's OIDC identity) is revoked after artifacts were already signed and deployed with it. | $\Delta_{\mathrm{rec}}$, $\Delta_{\mathrm{enf}}$ | **Yes.** The ConfigMap-driven revocation fault used throughout Sections 7-8 is exactly this class. |
| D3 | **Organization policy change** | A2 (identity/policy) | A cluster operator tightens a `ClusterImagePolicy` (e.g. requires a new signer) underneath an already-admitted pod. | $\Delta_{\mathrm{rec}}$ | **Partially.** Measured once, as a baseline observation against Sigstore Policy Controller (Section 7.2) — not exercised as a fault class against this paper's own operator/scheduler comparison. **Gap**, disclosed here rather than implied to be covered. |
| D4 | **Provenance/attestation policy change** | A1 (artifact/build) | A required SLSA level is raised, or a build-attestation policy is tightened, retroactively making an already-admitted artifact's original attestation insufficient. | $\Delta_{\mathrm{rec}}$ | **No.** Not exercised as a fault class anywhere in this study. **Gap.** |
| D5 | **Trusted-root compromise or rotation** | A2/A3 (identity + proofs) | A CA root (e.g. Fulcio's own signing root) is rotated or a root key is compromised, invalidating a whole class of previously-issued certificates at once. | $\Delta_{\mathrm{pub}}$, $\Delta_{\mathrm{prop}}$, $\Delta_{\mathrm{rec}}$ (all at once, at scale) | **No.** This is arguably the most systemically severe class (it invalidates many artifacts simultaneously, not one) and this paper measures nothing about it. **Gap**, and one worth naming explicitly in Threats to Validity (Part U) rather than leaving as a silent absence. |
| D6 | **New evidence invalidating prior trust (retroactive)** | A1 (artifact) | A later, independent re-analysis (not a new external event) finds an already-signed, already-admitted build violated its own claimed provenance (e.g. a build-reproducibility audit fails after the fact). | $\Delta_{\mathrm{rec}}$ | **No**, distinct from D1: D1's trigger is a genuinely new external event (a CVE disclosed today for a vulnerability that may have always been present); D6's trigger is new *evidence* about a *past* state, with no new vulnerability having been introduced. This paper's fault classes are all D1/D2-shaped (new external event); no experiment isolates a purely retroactive-evidence trigger. **Gap.** |
| D7 | **Evidence-source outage or freshness expiry** | A3 (proofs) | A revocation/vulnerability data source becomes transiently unavailable or its data goes stale, with no compromise having actually occurred. | $\Delta_{\mathrm{prop}}$ (source-side), and the *scheduler's own response* to the absence of evidence | **Yes.** This is exactly H3's transient, benign 10-second outage fault class (Section 8.2) — the paper's single most consequential finding (the age-monotonicity bug) was found while measuring this class. |

## Honest coverage summary

Of the 7 classes, this paper directly measures **D1, D2, D7**, partially
measures **D3**, and has a disclosed, unmeasured gap for **D4, D5, D6**. This
is a narrower empirical footprint than an unscoped reading of "the Trust
Revocation Gap" might imply, and the paper's claims should be scoped
accordingly (Part R/U: every TRG measurement in this paper is, precisely, a
measurement for decay classes D1/D2/D7, not a general-purpose claim about
"trust decay" as an unqualified category).

## Why D5 (root compromise) deserves special mention

D5 is qualitatively different from the other six: it is the one class where
a single event invalidates *many* artifacts' trust simultaneously rather than
one artifact's. This paper's scalability experiment (Section 9) measures
concurrent *monitoring* load (many artifacts, independently checked) but does
not measure a correlated *simultaneous* invalidation event, which would stress
a different part of the system (e.g. a burst of state transitions all at
once, rather than steady-state polling load). Flagged here as a concrete,
scoped direction for future work rather than folded silently into the
existing scalability claim.

## Mapping to the formal model

Property P1 (detection bound) and P2 (non-oscillation) are stated generically
over "source $i$'s evidence" and do not name a decay class — this is
appropriate, since the proofs do not depend on *why* evidence changed, only on
the age-monotonicity and input-integrity conditions (M) and (I). This
taxonomy does not require changing `model/FORMAL_MODEL.md`; it clarifies
which real-world *instances* of "source $i$'s evidence changing" this paper's
experiments actually instantiate (D1/D2/D7) versus which remain purely
hypothetical instances of the same formal model (D3 partially, D4/D5/D6 not
at all).
