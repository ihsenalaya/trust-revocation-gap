# SEARCH_PROTOCOL.md

Historical research note: references to manuscript paths describe earlier
work. The manuscript is maintained separately and is not included in this release.

Part A of the Q1 repositioning mission (`prompt.txt`, 2026-08-10). States the
actual literature search protocol executed this session — not a hypothetical
one — so a reader can judge coverage and reproduce the search.

## Scope question this search protocol answers

Given a Kubernetes-deployed container artifact that has already passed
build/admission-time verification (Sigstore/in-toto/SLSA), what prior work
measures or mechanizes re-checking that artifact's continued trustworthiness
after admission, and how does it decompose or bound the delay of doing so?

## Databases / sources searched

- USENIX Security Symposium proceedings (usenix.org), 2004-2026
- NDSS Symposium proceedings (ndss-symposium.org)
- IEEE Symposium on Security and Privacy proceedings
- dblp.uni-trier.de (author/venue/page cross-checks)
- IETF Datatracker (datatracker.ietf.org) for RFCs and active working-group drafts (RATS, SCITT, TRANS/Certificate Transparency)
- OpenID Foundation and OpenSSF/SLSA specification sites directly (primary source for spec version/date, not a secondary summary)
- arXiv (for pre-proceedings versions of forthcoming venues, e.g. USENIX Security 2026)
- General web search (used only to locate the above primary sources, not as a citation source itself)

## Search terms used this session (verbatim query strings)

- `"The Broken Shield" Doowon Kim revocation Windows code-signing PKI USENIX Security 2018`
- `"Let's Revoke" Trevor Smith Luke Dickinson Kent Seamons NDSS 2020 scalable global certificate revocation`
- `CHAINIAC Nikitin proactive software-update transparency skipchains USENIX Security 2017`
- `RFC 9162 Certificate Transparency Version 2.0 authors date`
- `RFC 9943 SCITT architecture trustworthy transparent digital supply chains 2026`
- `Kalu USENIX Security 2025 software supply chain trust revocation OR vulnerability propagation`
- `SLSA specification v1.2 release notes changes from v1.0`
- `SBOM exchange USENIX Security 2026 paper vulnerability disclosure supply chain`
- Direct WebFetch of primary sources for exact author lists / page numbers / dates (USENIX presentation pages, dblp records, ndss-symposium.org paper page, arXiv abstract page, openid.net spec page, slsa.dev blog) once a candidate was identified by the queries above.

## Inclusion criteria

A candidate is included in `refs.bib` if it satisfies at least one of:

1. **Mandatory seed reference (B1-B14)** — explicitly named as required by the mission brief, regardless of how central it turns out to be to the final novelty argument (inclusion is about honest positioning, not cherry-picking only favorable comparisons).
2. **Directly measures or standardizes some part of the TRG's four terms** ($\Delta_{\mathrm{pub}}, \Delta_{\mathrm{prop}}, \Delta_{\mathrm{rec}}, \Delta_{\mathrm{enf}}$) in any plane (artifact, identity, or proofs), even if not for containers/Kubernetes specifically.
3. **Is the closest existing methodological cousin** to this paper's actual empirical method (real, controlled, live measurement of a revocation/re-evaluation mechanism against real infrastructure), regardless of domain, so the novelty claim is tested against the hardest comparison available, not the easiest.
4. **Provides a statistical method this paper's analysis pipeline uses** (Mann-Whitney, Kruskal-Wallis, Cliff's $\delta$, Benjamini-Hochberg FDR, Shapiro-Wilk) — cited for methodological correctness, not as related work.

## Exclusion criteria (and why some obvious candidates are absent)

- General SBOM-format specifications (CycloneDX, SPDX) are treated as data
  formats, not research contributions requiring a citation, consistent with
  the existing text at `paper/main.tex:58` ("SBOM formats... not separately
  cited here"). This is an intentional, disclosed scope limit, not an
  oversight — flagged in `GAP_ANALYSIS.md` for a reviewer to challenge if they
  disagree.
- Industry blog posts and vendor marketing pages surfaced by the general web
  searches above (e.g. generic "SBOM security in 2026" trend pieces) were
  excluded as non-peer-reviewed and non-primary.
- Papers found only as forward/backward citations without independently
  verifying their own venue/year/authors were not added — every entry in
  `refs.bib` was checked against a primary source this session (see
  `BIBLIOGRAPHY_AUDIT.md`).

## What this search protocol does not claim

This is a targeted, mission-directed search anchored on the 14 mandatory seed
references plus this paper's own analysis dependencies (21 entries total as
of 2026-08-10) — it is not a systematic/PRISMA-style literature review with
independent forward/backward snowballing to saturation, and does not claim
to be. A full systematic review of container-supply-chain trust literature is
out of scope for what a single session can honestly execute; `GAP_ANALYSIS.md`
states this limitation explicitly rather than presenting 21 references as an
exhaustive survey.
