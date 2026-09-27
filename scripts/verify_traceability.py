#!/usr/bin/env python3
"""Verifies results/MANIFEST.json against the real files on disk (every
SHA-256 recomputed, not trusted from the manifest itself), and
cross-checks every results path cited in RESULT_TRACEABILITY.md against a
manifest entry.

Exit code 0 only if every check passes, including the required result
traceability document. No manuscript is required.
"""
import hashlib
import json
import pathlib
import re
import sys

BASE = pathlib.Path(__file__).resolve().parent.parent
MANIFEST_PATH = BASE / "results" / "MANIFEST.json"
TRACEABILITY_PATH = BASE / "RESULT_TRACEABILITY.md"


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


def verify_documented_results_against_manifest():
    """Require the experimental traceability document and its result entries."""
    if not TRACEABILITY_PATH.exists():
        return "FAIL", ["RESULT_TRACEABILITY.md not found - required traceability input is missing."]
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
    trace_status, trace_failures = verify_documented_results_against_manifest()

    print(f"Manifest entries checked: {manifest['n_entries']}", file=sys.stderr)
    print(f"Hash verification: {'PASS' if not hash_failures else 'FAIL'} ({len(hash_failures)} mismatches)", file=sys.stderr)
    print(f"Orphan-file check: {'PASS' if not orphan_failures else 'FAIL'} ({len(orphan_failures)} orphans)", file=sys.stderr)
    print(f"Documented-results cross-check: {trace_status}", file=sys.stderr)
    for f in hash_failures + orphan_failures:
        print(f"  - {f}", file=sys.stderr)
    if trace_status == "FAIL":
        for f in trace_failures:
            print(f"  ({trace_status}) {f}", file=sys.stderr)

    if all_failures or trace_status == "FAIL":
        print("\nFAIL: traceability check did not pass.", file=sys.stderr)
        sys.exit(1)
    print("\nPASS.", file=sys.stderr)
    sys.exit(0)


if __name__ == "__main__":
    main()
