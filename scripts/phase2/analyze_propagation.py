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
    """Parse an ISO-8601-ish timestamp from OSV, NVD, or GHSA. NVD's REST
    API 2.0 (checked directly against real downloaded records, e.g.
    data/raw/nvd/CVE-2007-2243.json: "2007-04-25T16:19:00.000") returns
    timestamps with NO timezone suffix at all, unlike OSV's ("...Z") and
    GHSA's — a real, confirmed API quirk, not an assumption. NVD's own
    documentation states these are UTC, so a naive result here is given
    UTC tzinfo explicitly; this is what let a real comparison across
    sources (nvd_pub - osv_pub) proceed instead of raising
    "can't subtract offset-naive and offset-aware datetimes"."""
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except Exception:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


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
    ghsa_osv_lag_excl_2022_05_backfill = []  # see LIMITATIONS.md L-09
    n_ghsa_backfill_spike = 0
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

        ghsa_is_backfill_spike = False
        if ghsa_p.exists():
            coverage["ghsa"] += 1
            ghsa_data = json.loads(ghsa_p.read_text())
            advisories = ghsa_data.get("advisories", [])
            if advisories:
                raw_pub = advisories[0].get("published_at")
                ghsa_pub = parse_iso(raw_pub)
                # LIMITATIONS.md L-09: real, verified finding — 36% of a
                # sample carried this exact month, traced to GitHub's 2022
                # bulk-import of historical NVD-sourced advisories, not a
                # real publication event. Excluded from the "excl" series
                # below rather than silently left in an uncaveated mean.
                if raw_pub and raw_pub.startswith("2022-05"):
                    ghsa_is_backfill_spike = True
                    n_ghsa_backfill_spike += 1

        if osv_pub and nvd_pub:
            nvd_osv_lag.append((nvd_pub - osv_pub).total_seconds())
        if osv_pub and ghsa_pub:
            lag = (ghsa_pub - osv_pub).total_seconds()
            ghsa_osv_lag.append(lag)
            if not ghsa_is_backfill_spike:
                ghsa_osv_lag_excl_2022_05_backfill.append(lag)

        present_in = [s for s, p in (("osv", osv_pub), ("nvd", nvd_pub), ("ghsa", ghsa_pub)) if p is not None]
        if 0 < len(present_in) < 3:
            disagreements.append({"cve": cve, "present_in": present_in})

    return {
        "status": "OK",
        "coverage_out_of_sampled": coverage,
        "nvd_minus_osv_publication_lag_seconds": describe(nvd_osv_lag),
        "ghsa_minus_osv_publication_lag_seconds_RAW_INCLUDES_2022_BACKFILL_ARTIFACT": describe(ghsa_osv_lag),
        "n_ghsa_2022_05_backfill_spike_excluded": n_ghsa_backfill_spike,
        "ghsa_minus_osv_publication_lag_seconds_excl_2022_05_backfill": describe(ghsa_osv_lag_excl_2022_05_backfill),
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
