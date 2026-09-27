# Version 1.0.1 — archival preparation

Date: 27 September 2026.

This release packages the operator, raw and processed measurements, experiment
scripts, manuscript source and compiled PDF for Zenodo. The manuscript's
primary campaign remains `trg-v4-final`. The September `trg-v5-termination`
measurements are an exploratory supplement with an explicit chronology and
unresolved timing limitations, not a replacement for the manuscript dataset.

## Changes from 1.0.0

- Added the completed supplementary campaign, corrected default series,
  refreshed analysis and initial audit; preserved contaminated and superseded
  records with explicit provenance and exclusion from active analysis.
- Replaced the old preliminary-study number checker with checks of the
  current manuscript's five numerical result tables and abstract, recomputed
  from raw observations at displayed precision. Corrected one rounding error:
  the two-worker collector median is 6.11 ms, not 6.12 ms.
- Repaired the traceability path and documented validation commands; missing
  required traceability now fails. Added exact primary-campaign sample
  accounting and a separate supplemental integrity validator.
- Added pinned Python analysis dependencies, envtest installation and CI
  coverage for the archive checks. Removed unused siunitx configuration from
  the manuscript to avoid an unnecessary build dependency.
- Hardened future experiment runs against silently successful API-list and
  subprocess failures. Historical source snapshots and raw observations
  remain available; no archived experiment was rerun during packaging.
- Added a reproducible archive builder with internal SHA-256 inventory and
  an external archive checksum. Version metadata is 1.0.1.

## Known limits

The supplementary default rerun was collected after the other profiles;
API disappearance and runtime stop are distinct endpoints; two UTC stability
windows cannot independently establish the declared one-second threshold.
These limits are retained, not repaired by changing recorded observations.
See `results/campaigns/trg-v5-termination/README.md` and `LIMITATIONS.md`.

Data validation checks integrity and selected quantitative claims; it does
not constitute peer review or independent replication of the historical live
campaigns. Retrospective source captures retain their third-party attribution;
Apache-2.0 covers this repository's original code and documentation, not a
relicensing of upstream captured material.

## Publish the prepared artifact

Run the checks in `REPRODUCIBILITY.md`, then `python3 scripts/build_zenodo_archive.py`.
The resulting `dist/trust-revocation-gap-1.0.1.zip` and `.sha256` sidecar are
ready for a manual Zenodo upload. The ZIP includes current release files even
before they have been committed and records its base commit and dirty paths;
it must not be represented as the existing Git tag `v1.0.0`.

For GitHub-triggered archiving instead, review and commit the prepared files,
push them, then create a **new** `v1.0.1` release after enabling the repository
in Zenodo. Do not move the existing `v1.0.0` tag. This preparation does not
publish, push, tag, or overwrite any existing Zenodo record.

Zenodo uses `.zenodo.json` in preference to `CITATION.cff` when both exist:
<https://help.zenodo.org/docs/github/describe-software/zenodo-json/>.
After publication, add the assigned release DOI to the repository citation
metadata; no DOI has been invented or reserved by this preparation.
