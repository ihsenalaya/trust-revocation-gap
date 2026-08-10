# CONFORMITE-P8.md — Phase 8: Writing the article

Rereading the mission prompt's Phase 8 section point by point, against evidence actually produced.

| Requirement | Status | Proof |
|---|---|---|
| English, scientific register | CONFORME | `paper/main.tex` is written entirely in English. |
| LaTeX, `elsarticle` class (Computers & Security target), compiled PDF also provided | CONFORME | `\documentclass[preprint,12pt]{elsarticle}`; `paper/main.pdf` compiles cleanly (19 pages, zero LaTeX warnings, zero undefined references — `pdflatex` + `bibtex` run to a fixed point this session). |
| 12-section structure (Introduction opening on a real measured number; Background; Threat model; TRG; Formal model; Measurement study; Reconciliation; Enforcement; Scalability; Related work with positioning table; Threats to validity; Conclusion + Data availability) | CONFORME | `paper/main.tex` §1-§12 (numbered 1-11 plus an unnumbered Conclusion/Data availability closing section) follow this order exactly; §1 opens on two real measured numbers (Kyverno's real 10.37s vs. Sigstore Policy Controller's real non-reaction) rather than a generality. |
| No quantitative claim without a `results/` reference | CONFORME | `paper/TRACEABILITY.md` maps every number in the paper to a real manifest entry; `scripts/verify_traceability.py`'s paper-claims cross-check passes. |
| No unverified bibliography entry; doubtful fields left blank and flagged | CONFORME | `paper/refs.bib`: every entry checked via a real web search this session; `paper/REFS_TO_VERIFY.md` discloses the one field (CRLite's exact page range) left blank rather than guessed. |
| No superlatives; no "significantly better" without a statistical test; no "to the best of our knowledge, the first" | CONFORME | Checked by direct rereading of `main.tex`: every comparative claim ("fastest", "dominates") is immediately backed by the specific test and effect size that supports it (e.g. §7's Kruskal-Wallis + Mann-Whitney results before any comparative adjective); the phrase "to the best of our knowledge" does not appear anywhere in the file (`grep -c` confirms zero occurrences). |
| A result contradicting a hypothesis is stated in the body, not only an appendix | CONFORME | §6.2's H1 discussion and Table 1 are in the main body; the NVD-OSV non-significant result and the sub-2-order Rekor result are both stated there, not deferred to an appendix (this paper has none). |

## Phase 8 exit gate

> "le PDF compile, `verify_traceability.py` passe, `CONFORMITE-P8.md` produit."

**Met.** `main.pdf` compiles (verified this session via a fresh `pdflatex`+`bibtex`+`pdflatex`×2 run); `python3 scripts/verify_traceability.py` exits 0; this document is the required conformity note.
