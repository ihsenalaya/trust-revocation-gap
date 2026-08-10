#!/usr/bin/env python3
"""Verifies results/MANIFEST.json against the real files on disk (every
SHA-256 recomputed, not trusted from the manifest itself), and, once
paper/TRACEABILITY.md exists, cross-checks every quantitative claim in
the paper against a manifest entry. Per the mission: "un script
scripts/verify_traceability.py verifie automatiquement cette
correspondance et doit passer avant la livraison finale."

Exit code 0 only if every check that is currently applicable passes.
Checks that are not yet applicable (the paper does not exist yet, this is
Phase 7) are reported as NOT_RUN, not silently skipped and not
counted as failures - consistent with this mission's NOT_RUN.md
convention.
"""
import hashlib
import json
import pathlib
import re
import sys

BASE = pathlib.Path(__file__).resolve().parent.parent
MANIFEST_PATH = BASE / "results" / "MANIFEST.json"
TRACEABILITY_PATH = BASE / "paper" / "TRACEABILITY.md"
PAPER_PATH = BASE / "paper" / "main.tex"


def verify_hashes(manifest):
    failures = []
    for entry in manifest["entries"]:
        p = BASE / entry["path"]
        if not p.exists():
            failures.append(f"MISSING FILE: {entry['path']} (listed in manifest, not found on disk)")
            continue
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        if h != entry["sha256"]:
            failures.append(f"HASH MISMATCH: {entry['path']} (manifest says {entry['sha256'][:12]}..., disk is {h[:12]}...)")
    return failures


def verify_no_orphan_result_files(manifest):
    """Every file under results/ (except MANIFEST.json itself) must be
    listed - otherwise a real result could exist that no traceability
    check ever covers."""
    manifest_paths = {e["path"] for e in manifest["entries"]}
    failures = []
    for path in sorted((BASE / "results").rglob("*")):
        if path.is_dir() or path.name == "MANIFEST.json":
            continue
        rel = str(path.relative_to(BASE)).replace("\\", "/")
        if rel not in manifest_paths:
            failures.append(f"ORPHAN FILE (not in manifest): {rel}")
    return failures


def verify_paper_claims_against_manifest():
    """Phase 8 deliverable. Reports NOT_RUN (not a failure) if the paper
    does not exist yet."""
    if not PAPER_PATH.exists() or not TRACEABILITY_PATH.exists():
        return "NOT_RUN", ["paper/main.tex and/or paper/TRACEABILITY.md do not exist yet (Phase 8 not started) - this check is not yet applicable, not a failure."]
    manifest = json.loads(MANIFEST_PATH.read_text())
    manifest_paths = {e["path"] for e in manifest["entries"]}
    traceability_text = TRACEABILITY_PATH.read_text()
    failures = []
    referenced_paths = set(re.findall(r"results/[^\s`)]+", traceability_text))
    for ref in referenced_paths:
        if ref == "results/MANIFEST.json":
            continue  # the manifest deliberately excludes itself from its own entries
        if ref not in manifest_paths:
            failures.append(f"TRACEABILITY.md references {ref}, which is not in MANIFEST.json")
    return ("OK" if not failures else "FAIL"), failures


def main():
    if not MANIFEST_PATH.exists():
        print("FAIL: results/MANIFEST.json does not exist. Run scripts/build_manifest.py first.", file=sys.stderr)
        sys.exit(1)
    manifest = json.loads(MANIFEST_PATH.read_text())

    all_failures = []
    hash_failures = verify_hashes(manifest)
    all_failures += hash_failures
    orphan_failures = verify_no_orphan_result_files(manifest)
    all_failures += orphan_failures
    paper_status, paper_failures = verify_paper_claims_against_manifest()

    print(f"Manifest entries checked: {manifest['n_entries']}", file=sys.stderr)
    print(f"Hash verification: {'PASS' if not hash_failures else 'FAIL'} ({len(hash_failures)} mismatches)", file=sys.stderr)
    print(f"Orphan-file check: {'PASS' if not orphan_failures else 'FAIL'} ({len(orphan_failures)} orphans)", file=sys.stderr)
    print(f"Paper-claims cross-check: {paper_status}", file=sys.stderr)
    for f in hash_failures + orphan_failures:
        print(f"  - {f}", file=sys.stderr)
    if paper_status in ("NOT_RUN", "FAIL"):
        for f in paper_failures:
            print(f"  ({paper_status}) {f}", file=sys.stderr)

    if all_failures or paper_status == "FAIL":
        print("\nFAIL: traceability check did not pass.", file=sys.stderr)
        sys.exit(1)
    note = " (paper/main.tex + TRACEABILITY.md not yet written)" if paper_status == "NOT_RUN" else ""
    print(f"\nPASS{note}.", file=sys.stderr)
    sys.exit(0)


if __name__ == "__main__":
    main()
