# Version 1.0.2 — experimental artifacts only

Date: 27 September 2026.

This release contains the operator, tests, experiment scripts, raw and processed
measurements, and reproducibility documentation. The article is maintained
separately; manuscript sources, bibliography, article figures and compiled
article PDF have been removed from this version.

## Changes

- Removed `paper/` and the unpublished article's preferred citation.
- Replaced manuscript-table checks with direct validation of experimental
  statistics, retaining campaign counts, endpoint and provenance checks.
- Updated documentation and metadata to describe software and experiments.
- Excluded manuscript files from the archive builder and ignored future local
  `paper/`, `.tex` and `.bib` files to prevent accidental inclusion.
- Preserved all raw experimental observations, the corrected supplementary
  default series, refreshed analysis and audit from the preceding preparation.

The primary campaign remains `trg-v4-final`. The September
`trg-v5-termination` measurements are an exploratory supplement. The default
rerun was collected after the other profiles; API disappearance and runtime
stop are distinct endpoints; two UTC stability windows cannot independently
establish the declared one-second threshold. See the campaign README and
`LIMITATIONS.md`. No historical experiment was rerun during packaging.

Removing files from this version does not erase older Git commits or previously
published versions. Historical notes and provenance records may still refer
to the separately maintained research article.

## Prepare the Zenodo upload

Run the checks in `REPRODUCIBILITY.md`, then:

```bash
python3 scripts/build_zenodo_archive.py
```

Upload `dist/trust-revocation-gap-1.0.2.zip` and its `.sha256` sidecar to Zenodo
for a manual deposit. The ZIP records the base commit, local changes and a
per-file checksum inventory. It contains no `.git` history or manuscript.

For GitHub-triggered archiving, enable the repository in Zenodo and publish a
GitHub release from tag `v1.0.2`. A tag alone does not publish a GitHub release.
The archive builder does not publish to either service.

Zenodo uses `.zenodo.json` in preference to `CITATION.cff` when both exist:
<https://help.zenodo.org/docs/github/describe-software/zenodo-json/>.
Add the assigned DOI after publication; no DOI is invented by this preparation.

Apache-2.0 covers this repository's original code and documentation, not a
relicensing of upstream captured material. Validation checks consistency and
selected statistics; it does not establish independent replication or peer review.
