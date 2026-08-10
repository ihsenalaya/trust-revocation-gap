# NOT_RUN.md

Experiments or measurements the mission's own plan named that were genuinely not executed, with the real reason and the alternative pursued instead where one exists. Per the mission's rule: "si le blocage persiste, marque l'expérience NOT_RUN dans le manifeste et poursuis les autres" — nothing below was quietly dropped from any report; each is cross-referenced from the phase document that first named it.

---

## NR-01 — Duration of inter-source coverage disagreement (Phase 2, point 4)

**What the mission asked for:** "mesure les désaccords inter-sources : fréquence et durée des situations où une source classe un artefact dégradé et une autre le classe digne de confiance" — both the frequency and the duration of inter-source disagreement.

**What was measured:** frequency only. `results/propagation/propagation_distributions.json`'s `n_source_coverage_disagreements` (47 of 300 sampled CVEs where at least one source has no record of a CVE another source does) is real and complete.

**Why duration was not run, after three genuinely different approaches were considered:**
1. Compute duration directly from the collected data — impossible: every OSV/NVD/GHSA record collected this mission is a single, retrospective snapshot ("does this source have a record of this CVE as of the day we queried it"), not a time series. A disagreement's *duration* (how long until the lagging source catches up) requires observing the same CVE at two or more points in time, which this mission's retrospective, single-pass collection design cannot produce after the fact.
2. Approximate duration via each source's own publication-lag distribution (already measured, Section on `nvd_minus_osv_publication_lag_seconds` etc.) — rejected as a substitute rather than declared as one: publication lag for CVEs that *are* eventually covered by both sources is a different quantity from disagreement duration for CVEs where coverage genuinely never converges within the observation window, and conflating them would misrepresent the second, rarer case as measured when it was not.
3. Launch a new, short prospective monitoring pass (re-query the same 47 disagreeing CVEs after some days) — technically possible but out of scope for the time remaining in this mission, and the mission's own text elsewhere explicitly rules out a prospective collection campaign ("une collecte prospective de six mois est impossible dans cette mission").

**Status:** genuinely `NOT_RUN`. No substitute value appears anywhere in `results/` or the paper for this specific quantity.

---

## NR-02 — GitHub Actions workflow triggered on a real hosted runner (mission section 5)

**What the mission asked for:** write workflows, commit them, and **actually trigger** them via `gh workflow run`, retrieving artifacts via `gh run download` — or, if triggering is not possible, state explicitly in `DEVIATIONS.md` that they were not run on a GitHub runner.

**What was done:** `.github/workflows/reproducibility.yml` was written and committed, covering the deterministic, network-independent checks this project can meaningfully reproduce on a hosted runner (operator unit tests, the offline F01-F19 bench replay, `verify_traceability.py`).

**Why triggering is currently NOT_RUN:** `gh workflow run` requires the workflow file to exist on the *remote* — it cannot dispatch a workflow that has only been committed locally. As of this writing, pushing to the remote is pending the repository owner's decision on a local git hook issue (a global, machine-level `terraform fmt` hook unrelated to this project that is blocking pushes with a false positive) — see the session record for the exact exchange. This is a real, external, human-decision blocker, not a technical inability on this project's part.

**Resolution path, not a permanent gap:** once the push succeeds, this task is exactly `gh workflow run reproducibility.yml` followed by `gh run watch` and `gh run download` — no further engineering work is required, and this file should be updated (this entry removed or marked resolved) the moment that happens.
