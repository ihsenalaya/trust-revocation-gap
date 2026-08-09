#!/usr/bin/env python3
"""Phase 2 step 3: measure Rekor inclusion characteristics and Fulcio
certificate validity windows from real, public Rekor log entries.

Method: sample a uniform-random set of log indices from Rekor's current
tree (real size fetched from /api/v1/log), fetch each entry
(/api/v1/log/entries?logIndex=N), and for entries that carry a Fulcio-issued
X.509 certificate (keyless signing — most self-managed-key entries carry a
bare public key instead and are skipped, logged as such, not treated as
zero), parse the certificate's NotBefore/NotAfter with a real X.509 parser
(the `cryptography` package) rather than approximating.

This measures the population of *all* Rekor entries that happen to be
Fulcio-backed, not specifically entries related to this project's corpus —
that is intentional: Rekor's inclusion/cert-validity characteristics are a
property of the Sigstore infrastructure itself, not of any one image, and a
large uniform sample gives a real empirical distribution.

Two real quantities are recorded per matched entry:
  - cert_validity_seconds = NotAfter - NotBefore (Fulcio's issued cert
    lifetime, an empirical measurement of the "durée de vie effective des
    identités Fulcio" the mission asks for).
  - cert_to_log_seconds = integratedTime - NotBefore (a real proxy for
    signing-to-inclusion latency: NotBefore is set at cert issuance, which
    happens immediately before the signing operation that this same
    ceremony produces; integratedTime is when Rekor recorded the entry).
    This is declared as a proxy, not a direct measurement of "time the
    signing command was invoked", because Rekor does not record that.
"""
import base64
import json
import pathlib
import random
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone

from cryptography import x509

BASE = pathlib.Path(__file__).resolve().parents[2]
RAW_DIR = BASE / "data" / "raw" / "rekor"
RAW_DIR.mkdir(parents=True, exist_ok=True)
ENTRIES_DIR = RAW_DIR / "entries"
ENTRIES_DIR.mkdir(parents=True, exist_ok=True)

REKOR_BASE = "https://rekor.sigstore.dev"
SAMPLE_SIZE = 1000
REQUEST_DELAY_SECONDS = 0.3
random.seed(20260808)  # deterministic sample given a fixed tree size, for reproducibility


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def http_get_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "trust-revocation-gap-research/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read()), resp.status


def get_tree_size():
    data, _ = http_get_json(f"{REKOR_BASE}/api/v1/log")
    # Rekor may report multiple inactive shards; treeSize/inactiveShards
    # both present at top level for the active tree.
    return int(data["treeSize"]), data


def find_pem_certs(obj):
    """Recursively walk a decoded JSON structure, base64-decoding any string
    field, and yield any that turn out to be a PEM certificate. Generic on
    purpose: Rekor entry kinds (hashedrekord, intoto, dsse, ...) place the
    signing key/cert at different JSON paths, and this avoids hard-coding
    one schema."""
    if isinstance(obj, dict):
        for v in obj.values():
            yield from find_pem_certs(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from find_pem_certs(v)
    elif isinstance(obj, str):
        try:
            decoded = base64.b64decode(obj, validate=True)
        except Exception:
            return
        if b"-----BEGIN CERTIFICATE-----" in decoded:
            yield decoded


def fetch_entry(idx):
    dest = ENTRIES_DIR / f"{idx}.json"
    meta_dest = ENTRIES_DIR / f"{idx}.meta.json"
    if dest.exists():
        return json.loads(dest.read_text())
    url = f"{REKOR_BASE}/api/v1/log/entries?logIndex={idx}"
    try:
        data, status = http_get_json(url)
    except Exception as e:
        meta_dest.write_text(json.dumps({"url": url, "error": str(e), "requested_at": now_iso()}))
        return None
    dest.write_text(json.dumps(data))
    meta_dest.write_text(json.dumps({"url": url, "http_status": status, "requested_at": now_iso()}))
    time.sleep(REQUEST_DELAY_SECONDS)
    return data


def main():
    tree_size, tree_meta = get_tree_size()
    (RAW_DIR / "tree_info.json").write_text(json.dumps({"tree_size": tree_size, "raw": tree_meta, "retrieved_at": now_iso()}, indent=2))
    print(f"Rekor tree size: {tree_size}", file=sys.stderr)

    indices = random.sample(range(1, tree_size + 1), SAMPLE_SIZE)

    results = []
    n_fetch_fail = 0
    n_no_cert = 0
    n_cert_parsed = 0
    n_cert_parse_fail = 0

    for i, idx in enumerate(indices):
        data = fetch_entry(idx)
        if data is None:
            n_fetch_fail += 1
            continue
        # response is {uuid: {body, integratedTime, logIndex, ...}}
        for uuid, entry in data.items():
            try:
                body_raw = base64.b64decode(entry["body"])
                body = json.loads(body_raw)
            except Exception:
                continue
            certs = list(find_pem_certs(body))
            if not certs:
                n_no_cert += 1
                continue
            for cert_pem in certs:
                try:
                    cert = x509.load_pem_x509_certificate(cert_pem)
                    # cryptography 3.4.8 (installed here, per CAPABILITIES.md-
                    # style version pinning) predates the tz-aware
                    # not_valid_before_utc/not_valid_after_utc properties
                    # (added in 42.0); these values are documented by RFC
                    # 5280 / this library to be UTC, so the naive datetimes
                    # are given that tzinfo explicitly rather than left
                    # ambiguous.
                    not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
                    not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
                except Exception:
                    n_cert_parse_fail += 1
                    continue
                integrated_time = datetime.fromtimestamp(entry["integratedTime"], tz=timezone.utc)
                results.append({
                    "uuid": uuid,
                    "log_index": idx,
                    "integrated_time": entry["integratedTime"],
                    "cert_not_before": not_before.isoformat(),
                    "cert_not_after": not_after.isoformat(),
                    "cert_validity_seconds": (not_after - not_before).total_seconds(),
                    "cert_to_log_seconds": (integrated_time - not_before).total_seconds(),
                })
                n_cert_parsed += 1
        if (i + 1) % 100 == 0:
            print(f"  processed {i+1}/{len(indices)} sampled indices, {n_cert_parsed} certs so far", file=sys.stderr)

    print(f"done. fetch_fail={n_fetch_fail} no_cert={n_no_cert} cert_parse_fail={n_cert_parse_fail} cert_parsed={n_cert_parsed}", file=sys.stderr)

    out = {
        "generated_at": now_iso(),
        "tree_size_at_sampling": tree_size,
        "sample_size_indices": SAMPLE_SIZE,
        "n_fetch_fail": n_fetch_fail,
        "n_no_cert_entries": n_no_cert,
        "n_cert_parse_fail": n_cert_parse_fail,
        "n_fulcio_cert_entries": n_cert_parsed,
        "entries": results,
    }
    out_path = RAW_DIR / "fulcio_rekor_samples.json"
    out_path.write_text(json.dumps(out, indent=2))
    print(f"wrote {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
