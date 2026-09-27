# Release 1.0.1 validation record

Prepared locally on 27 September 2026. No live experiment campaign was rerun,
no Git tag was moved, and no remote release or Zenodo record was published.
The versioned ZIP represents the prepared working tree, with its base commit
and local changes recorded in its internal `ARCHIVE_CONTENTS.json`.

## Completed checks

| Check | Result |
|---|---|
| `go test ./...` in `operator/` | PASS, including the isolated controller/envtest suite |
| Offline fault-bench replay | PASS for 18 trace files covering F01–F19 (F05/F06 share a trace) |
| `scripts/phase10/test_evidence_source.py` | PASS, all 9 HTTP/signature/version/fault checks |
| `python3 -m unittest discover -s scripts/tests -v` | PASS, 9 regression tests for validation and experiment failure handling |
| Current manuscript numerical checks | PASS, five result tables and abstract recomputed from raw observations |
| Primary campaign validation | PASS, all gates including exact sample accounting and traceability |
| Primary derived summary | PASS, unchanged v4 summary matches raw observations |
| Supplemental archive validation | PASS for integrity and disclosures, with the limitations below explicitly retained |
| Result manifest | PASS, 63 entries, no hash mismatches, orphan files or unknown producers |
| `CITATION.cff` | PASS against the official CFF 1.2.0 JSON schema |
| `.zenodo.json` | Valid JSON with title, author, description, license, software type and version 1.0.1 |
| Python sources | All packaged scripts parse successfully |
| Manuscript PDF | Built with latexmk/pdfLaTeX/BibTeX, 16 pages; no undefined references/citations |

The TeX build emits non-fatal layout/PDF-bookmark warnings. The data checks
are scoped to the stated tables, observations and declared postconditions;
they do not establish independent replication or peer review.

Environment used for these checks: Python 3.10, NumPy 2.2.6, SciPy 1.15.3,
Matplotlib 3.10.9, cryptography 48.0.1, Go 1.27.1, and envtest Kubernetes 1.29.0.
These are release-verification tools, not a replacement for either historical
experiment environment. CI installs dependencies before running local checks;
it does not repeat the historical live campaigns.

## Scientific limits preserved in the release

The September supplement has a later, blocked default rerun instead of the
original interleaved order. API Pod absence and container-runtime first-zero
are distinct endpoints. Two UTC stability windows remain below the declared
one-second threshold, without saved monotonic durations to resolve them.
All 90 retained rows remain intact; contaminated observations and the original
stale summary are preserved as explicitly superseded provenance.

The supplemental validator's PASS denotes consistency with these disclosures,
not proof that all original protocol conditions held. The main manuscript
continues to use `trg-v4-final`, and its raw data were not altered.

## Package verification

`python3 scripts/build_zenodo_archive.py` reruns the archival data checks,
creates the ZIP and SHA-256 sidecar, then reads back every payload to verify
its hash, size and inventory coverage. To repeat the package check:

```bash
python3 scripts/build_zenodo_archive.py --verify dist/trust-revocation-gap-1.0.1.zip
```

Use `REPRODUCIBILITY.md` for all commands and `RELEASE_NOTES.md` for the
publication scope. Publication itself remains a separate action.
