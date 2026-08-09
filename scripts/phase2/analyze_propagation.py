#!/usr/bin/env python3
"""Phase 2 step 4/5: turn the raw, cached API responses in data/raw/ into
the distributions results/propagation/ is required to contain. Every number
here traces back to a specific file under data/raw/ — see
paper/TRACEABILITY.md once written, and the per-figure/table comments this
script's outputs are referenced from.

No missing value is ever imputed. If a CVE has no NVD entry, it is excluded
from NVD-dependent statistics and counted in a "coverage" table instead —
absence is data (that IS one of the mission's explicit measurements:
inter-source disagreement/coverage), not a gap to fill in.
"""
import json
import pathlib
import statistics
import sys
from datetime import datetime, timezone

BASE = pathlib.Path(__file__).resolve().parents[2]
RAW = BASE / "data" / "raw"
OUT = BASE / "results" / "propagation"
OUT.mkdir(parents=True, exist_ok=True)


def parse_iso(s):
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(s)
    except Exception:
        return None


def describe(values, unit="seconds"):
    """Full distribution, not just a mean — per the mission's explicit
    requirement (§Phase 2 pt.5, §Phase 7)."""
    if not values:
        return {"n": 0}
    v = sorted(values)
    n = len(v)
    def pct(p):
        if n == 1:
            return v[0]
        k = (n - 1) * p
        f = int(k)
        c = min(f + 1, n - 1)
        if f == c:
            return v[f]
        return v[f] + (v[c] - v[f]) * (k - f)
    return {
        "n": n,
        "unit": unit,
        "min": v[0],
        "p25": pct(0.25),
        "median": pct(0.50),
        "mean": statistics.fmean(v),
        "stdev": statistics.pstdev(v) if n > 1 else 0.0,
        "p75": pct(0.75),
        "p95": pct(0.95),
        "p99": pct(0.99),
        "max": v[-1],
    }


def analyze_rekor():
    path = RAW / "rekor" / "fulcio_rekor_samples.json"
    if not path.exists():
        return {"status": "NOT_RUN", "reason": "fulcio_rekor_samples.json missing"}
    data = json.loads(path.read_text())
    entries = data["entries"]
    validity = [e["cert_validity_seconds"] for e in entries]
    to_log = [e["cert_to_log_seconds"] for e in entries]
    out = {
        "status": "OK",
        "n_sampled_indices": data["sample_size_indices"],
        "n_fulcio_entries_found": len(entries),
        "fulcio_cert_hit_rate": len(entries) / data["sample_size_indices"] if data["sample_size_indices"] else None,
        "cert_validity_seconds": describe(validity),
        "cert_to_log_seconds_proxy_for_inclusion_latency": describe(to_log),
    }
    return out


def analyze_corpus_vulnerabilities():
    path = RAW / "distinct_vulnerabilities.json"
    if not path.exists():
        return {"status": "NOT_RUN"}
    distinct = json.loads(path.read_text())
    per_image_counts = {}
    severity_counts = {}
    for vid, v in distinct.items():
        for img in v["affected_images"]:
            per_image_counts[img] = per_image_counts.get(img, 0) + 1
        for sev in v["severities"]:
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
    return {
        "status": "OK",
        "n_distinct_vulnerabilities": len(distinct),
        "n_images_with_at_least_one_finding": len(per_image_counts),
        "findings_per_image": describe(list(per_image_counts.values()), unit="count"),
        "severity_counts_across_distinct_vulns": severity_counts,
    }


def analyze_multisource_timestamps():
    sample_path = RAW / "vuln_timestamp_sample.json"
    if not sample_path.exists():
        return {"status": "NOT_RUN"}
    sample = json.loads(sample_path.read_text())["sample"]

    coverage = {"osv": 0, "nvd": 0, "ghsa": 0, "total_sampled": len(sample)}
    nvd_osv_lag = []
    ghsa_osv_lag = []
    nvd_enrichment_lag = []  # lastModified - published, as a proxy for enrichment delay
    disagreements = []

    for cve in sample:
        osv_p = RAW / "osv" / f"{cve}.json"
        nvd_p = RAW / "nvd" / f"{cve}.json"
        ghsa_p = RAW / "ghsa" / f"{cve}.json"

        osv_pub = nvd_pub = ghsa_pub = None

        if osv_p.exists():
            coverage["osv"] += 1
            osv_data = json.loads(osv_p.read_text())
            osv_pub = parse_iso(osv_data.get("published"))

        if nvd_p.exists():
            coverage["nvd"] += 1
            nvd_data = json.loads(nvd_p.read_text())
            vulns = nvd_data.get("vulnerabilities", [])
            if vulns:
                cve_obj = vulns[0]["cve"]
                nvd_pub = parse_iso(cve_obj.get("published"))
                nvd_mod = parse_iso(cve_obj.get("lastModified"))
                if nvd_pub and nvd_mod and nvd_mod > nvd_pub:
                    nvd_enrichment_lag.append((nvd_mod - nvd_pub).total_seconds())

        if ghsa_p.exists():
            coverage["ghsa"] += 1
            ghsa_data = json.loads(ghsa_p.read_text())
            advisories = ghsa_data.get("advisories", [])
            if advisories:
                ghsa_pub = parse_iso(advisories[0].get("published_at"))

        if osv_pub and nvd_pub:
            nvd_osv_lag.append((nvd_pub - osv_pub).total_seconds())
        if osv_pub and ghsa_pub:
            ghsa_osv_lag.append((ghsa_pub - osv_pub).total_seconds())

        present_in = [s for s, p in (("osv", osv_pub), ("nvd", nvd_pub), ("ghsa", ghsa_pub)) if p is not None]
        if 0 < len(present_in) < 3:
            disagreements.append({"cve": cve, "present_in": present_in})

    return {
        "status": "OK",
        "coverage_out_of_sampled": coverage,
        "nvd_minus_osv_publication_lag_seconds": describe(nvd_osv_lag),
        "ghsa_minus_osv_publication_lag_seconds": describe(ghsa_osv_lag),
        "nvd_enrichment_lag_seconds_lastmodified_minus_published": describe(nvd_enrichment_lag),
        "n_source_coverage_disagreements": len(disagreements),
        "source_coverage_disagreement_examples": disagreements[:20],
    }


def main():
    out = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "rekor_fulcio": analyze_rekor(),
        "corpus_vulnerabilities": analyze_corpus_vulnerabilities(),
        "multisource_vuln_timestamps": analyze_multisource_timestamps(),
    }
    dest = OUT / "propagation_distributions.json"
    dest.write_text(json.dumps(out, indent=2))
    print(f"wrote {dest}", file=sys.stderr)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
