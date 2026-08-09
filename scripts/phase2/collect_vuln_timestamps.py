#!/usr/bin/env python3
"""Phase 2 step 3: for a sample of the distinct vulnerabilities found by
scan_vulnerabilities.py, collect real publication/enrichment timestamps
directly from OSV, NVD, and GitHub Security Advisories.

Why a sample, not every distinct vulnerability: NVD's public API without an
API key (this environment has none — CAPABILITIES.md) is rate-limited to
roughly 5 requests / rolling 30s window. The corpus produced far more
distinct CVE/GHSA IDs than could be run through that limit in the time
available for this mission (see the printed count this script logs before
sampling, and DEVIATIONS.md for the exact number and the sample size
chosen). This is the anticipated consequence of the keyless-NVD constraint
already flagged in CAPABILITIES.md §6, not a new, undisclosed cut.

Every request is cached to data/raw/{osv,nvd,ghsa}/<id>.json the first time
it succeeds; a re-run resumes rather than re-querying. A failed lookup
(including "not found", which is real, meaningful information — not every
CVE is in OSV, especially OS-package CVEs matched via NVD-CPE, not OSV
ecosystems) is recorded, never silently retried into a fabricated value.
"""
import json
import pathlib
import random
import sys
import time
import subprocess
import urllib.request
import urllib.error
from datetime import datetime, timezone

BASE = pathlib.Path(__file__).resolve().parents[2]
GRYPE_DIR = BASE / "data" / "raw" / "grype"
OSV_DIR = BASE / "data" / "raw" / "osv"
NVD_DIR = BASE / "data" / "raw" / "nvd"
GHSA_DIR = BASE / "data" / "raw" / "ghsa"
for d in (OSV_DIR, NVD_DIR, GHSA_DIR):
    d.mkdir(parents=True, exist_ok=True)

SAMPLE_SIZE = 300  # see module docstring; exact distinct-ID count is logged before sampling.
NVD_DELAY_SECONDS = 7.0  # conservative: ~4.3 req/30s, under the ~5/30s keyless limit, with margin for retries.
OSV_DELAY_SECONDS = 0.3
GHSA_DELAY_SECONDS = 0.5
random.seed(20260808)


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def collect_distinct_vulns():
    """Returns dict: vuln_id -> {affected_images: [...], data_sources: set(), severities: set()}"""
    distinct = {}
    for f in sorted(GRYPE_DIR.glob("*.json")):
        if f.name in ("grype_db_status.json", "grype_version.json") or f.name.endswith(".meta.json"):
            continue
        try:
            doc = json.loads(f.read_text())
        except Exception:
            continue
        image_ref = doc.get("source", {}).get("target", {}).get("userInput", f.stem)
        for m in doc.get("matches", []):
            vid = m["vulnerability"]["id"]
            entry = distinct.setdefault(vid, {"affected_images": [], "data_sources": set(), "severities": set(), "aliases": set()})
            entry["affected_images"].append(image_ref)
            entry["data_sources"].add(m["vulnerability"].get("dataSource", ""))
            entry["severities"].add(m["vulnerability"].get("severity", ""))
            for rel in m.get("relatedVulnerabilities", []):
                if rel.get("id"):
                    entry["aliases"].add(rel["id"])
    return distinct


def http_get_json(url, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": "trust-revocation-gap-research/1.0", **(headers or {})})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read()), resp.status


def fetch_osv(vuln_id):
    dest = OSV_DIR / f"{vuln_id}.json"
    if dest.exists():
        return "cached"
    try:
        data, status = http_get_json(f"https://api.osv.dev/v1/vulns/{vuln_id}")
    except urllib.error.HTTPError as e:
        (OSV_DIR / f"{vuln_id}.notfound.json").write_text(json.dumps({"http_status": e.code, "retrieved_at": now_iso()}))
        return f"http_{e.code}"
    except Exception as e:
        (OSV_DIR / f"{vuln_id}.error.json").write_text(json.dumps({"error": str(e), "retrieved_at": now_iso()}))
        return "error"
    data["_retrieved_at"] = now_iso()
    dest.write_text(json.dumps(data, indent=2))
    return "ok"


def fetch_nvd(cve_id):
    dest = NVD_DIR / f"{cve_id}.json"
    if dest.exists():
        return "cached"
    try:
        data, status = http_get_json(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}")
    except urllib.error.HTTPError as e:
        (NVD_DIR / f"{cve_id}.error.json").write_text(json.dumps({"http_status": e.code, "retrieved_at": now_iso()}))
        return f"http_{e.code}"
    except Exception as e:
        (NVD_DIR / f"{cve_id}.error.json").write_text(json.dumps({"error": str(e), "retrieved_at": now_iso()}))
        return "error"
    if data.get("totalResults", 0) == 0:
        (NVD_DIR / f"{cve_id}.notfound.json").write_text(json.dumps({"retrieved_at": now_iso()}))
        return "not_found"
    data["_retrieved_at"] = now_iso()
    dest.write_text(json.dumps(data, indent=2))
    return "ok"


def fetch_ghsa(cve_id):
    dest = GHSA_DIR / f"{cve_id}.json"
    if dest.exists():
        return "cached"
    try:
        out = subprocess.run(
            ["gh", "api", f"advisories?cve_id={cve_id}"],
            capture_output=True, text=True, timeout=30,
        )
    except Exception as e:
        (GHSA_DIR / f"{cve_id}.error.json").write_text(json.dumps({"error": str(e), "retrieved_at": now_iso()}))
        return "error"
    if out.returncode != 0:
        (GHSA_DIR / f"{cve_id}.error.json").write_text(json.dumps({"error": out.stderr[-500:], "retrieved_at": now_iso()}))
        return "error"
    try:
        data = json.loads(out.stdout)
    except Exception:
        (GHSA_DIR / f"{cve_id}.error.json").write_text(json.dumps({"error": "non-json gh api output", "retrieved_at": now_iso()}))
        return "error"
    if not data:
        (GHSA_DIR / f"{cve_id}.notfound.json").write_text(json.dumps({"retrieved_at": now_iso()}))
        return "not_found"
    (dest).write_text(json.dumps({"advisories": data, "_retrieved_at": now_iso()}, indent=2))
    return "ok"


def main():
    distinct = collect_distinct_vulns()
    print(f"distinct vulnerability IDs found by grype across the corpus: {len(distinct)}", file=sys.stderr)

    summary_path = BASE / "data" / "raw" / "distinct_vulnerabilities.json"
    summary_path.write_text(json.dumps(
        {vid: {**v, "data_sources": list(v["data_sources"]), "severities": list(v["severities"]), "aliases": list(v["aliases"]), "n_affected_images": len(v["affected_images"])} for vid, v in distinct.items()},
        indent=2,
    ))
    print(f"wrote {summary_path}", file=sys.stderr)

    all_ids = sorted(distinct.keys())
    cve_ids = [v for v in all_ids if v.startswith("CVE-")]
    print(f"of which CVE-prefixed (eligible for NVD lookup): {len(cve_ids)}", file=sys.stderr)

    if len(cve_ids) > SAMPLE_SIZE:
        sample = random.sample(cve_ids, SAMPLE_SIZE)
    else:
        sample = cve_ids
    print(f"sampling {len(sample)} of {len(cve_ids)} distinct CVE IDs for multi-source timestamp collection (see DEVIATIONS.md)", file=sys.stderr)

    (BASE / "data" / "raw" / "vuln_timestamp_sample.json").write_text(json.dumps({
        "generated_at": now_iso(),
        "total_distinct_vuln_ids": len(all_ids),
        "total_cve_prefixed_ids": len(cve_ids),
        "sample_size": len(sample),
        "sample": sample,
    }, indent=2))

    counts = {"osv": {}, "nvd": {}, "ghsa": {}}
    for i, cve in enumerate(sample):
        r_osv = fetch_osv(cve)
        counts["osv"][r_osv] = counts["osv"].get(r_osv, 0) + 1
        time.sleep(OSV_DELAY_SECONDS)

        r_ghsa = fetch_ghsa(cve)
        counts["ghsa"][r_ghsa] = counts["ghsa"].get(r_ghsa, 0) + 1
        time.sleep(GHSA_DELAY_SECONDS)

        r_nvd = fetch_nvd(cve)
        counts["nvd"][r_nvd] = counts["nvd"].get(r_nvd, 0) + 1
        time.sleep(NVD_DELAY_SECONDS)

        if (i + 1) % 10 == 0:
            print(f"[{i+1}/{len(sample)}] {cve}: osv={r_osv} ghsa={r_ghsa} nvd={r_nvd}", file=sys.stderr)

    print(f"done. counts={json.dumps(counts)}", file=sys.stderr)


if __name__ == "__main__":
    main()
