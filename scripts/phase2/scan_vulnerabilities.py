#!/usr/bin/env python3
"""Phase 2 step 2: enumerate real vulnerabilities per corpus image using the
real, installed `grype` binary (version pinned in CAPABILITIES.md) against
each image's digest-pinned reference (never a floating tag, so results are
reproducible against the exact bytes scanned).

This step's job is discovery (which vulnerability IDs affect which images),
not timestamps — per-vulnerability multi-source timestamps are collected
separately (collect_vuln_timestamps.py) by querying OSV/NVD/GHSA directly,
because copying dates out of grype's local vulnerability DB would be
trusting a secondary mirror's snapshot, not "querying the API" as the
mission requires.

Grype's own DB version/build date is recorded once per run (not per image)
so any later claim of the form "found by the scanner used" is traceable to
exactly which DB snapshot did the finding — DB staleness is a real,
disclosed factor (LIMITATIONS.md), not hidden.
"""
import json
import pathlib
import subprocess
import sys
import time
from datetime import datetime, timezone

BASE = pathlib.Path(__file__).resolve().parents[2]
RAW_DIR = BASE / "data" / "raw" / "grype"
RAW_DIR.mkdir(parents=True, exist_ok=True)
SCAN_TIMEOUT_SECONDS = 180


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def safe_name(repo_name):
    return repo_name.replace("/", "__")


def record_grype_db_info():
    out = subprocess.run(["grype", "db", "status", "-o", "json"], capture_output=True, text=True, timeout=30)
    dest = RAW_DIR / "grype_db_status.json"
    dest.write_text(out.stdout if out.returncode == 0 else json.dumps({"error": out.stderr}))
    version = subprocess.run(["grype", "version", "-o", "json"], capture_output=True, text=True, timeout=30)
    (RAW_DIR / "grype_version.json").write_text(version.stdout if version.returncode == 0 else json.dumps({"error": version.stderr}))


def scan_one(repo_name, digest):
    ref = f"{repo_name}@{digest}"
    dest = RAW_DIR / f"{safe_name(repo_name)}.json"
    meta_dest = RAW_DIR / f"{safe_name(repo_name)}.meta.json"
    if dest.exists() and meta_dest.exists():
        return "cached"

    start = time.time()
    try:
        out = subprocess.run(
            ["grype", ref, "-o", "json"],
            capture_output=True, text=True, timeout=SCAN_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        meta_dest.write_text(json.dumps({"ref": ref, "error": "timeout", "scanned_at": now_iso()}))
        return "timeout"

    elapsed = time.time() - start
    if out.returncode != 0:
        meta_dest.write_text(json.dumps({"ref": ref, "error": out.stderr[-2000:], "scanned_at": now_iso(), "elapsed_seconds": elapsed}))
        return "fail"

    dest.write_text(out.stdout)
    meta_dest.write_text(json.dumps({"ref": ref, "scanned_at": now_iso(), "elapsed_seconds": elapsed}))
    return "ok"


def main():
    record_grype_db_info()
    corpus = json.loads((BASE / "data" / "raw" / "dockerhub" / "corpus_final.json").read_text())["images"]
    print(f"scanning {len(corpus)} images with grype", file=sys.stderr)

    counts = {"ok": 0, "fail": 0, "timeout": 0, "cached": 0}
    for i, img in enumerate(corpus):
        status = scan_one(img["repo_name"], img["digest"])
        counts[status] += 1
        print(f"[{i+1}/{len(corpus)}] {status:8s} {img['repo_name']}", file=sys.stderr)

    print(f"done: {counts}", file=sys.stderr)


if __name__ == "__main__":
    main()
