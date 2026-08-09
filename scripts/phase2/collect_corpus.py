#!/usr/bin/env python3
"""Phase 2 step 1: build the real, public image corpus.

Sampling strategy (documented here because CORPUS_METHODOLOGY.md derives
from exactly this code, not from a separate hand-written description):

1. ALL images in Docker Hub's "library" (official) namespace — fully
   enumerable via a real, paginated public API call, zero cherry-picking.
2. Popular non-official images: Docker Hub's public search API
   (/v2/search/repositories/) is relevance-filtered, not a true unfiltered
   "top N by pulls" — it requires a non-empty query term. To approximate a
   global top-by-pulls list without hand-picking technology categories
   (which would inject the author's judgment about what's "popular tech"),
   this script sweeps all 26 single-letter queries with
   ordering=-pull_count and unions the results. This is systematic (an
   alphabet sweep, not a curated keyword list) but has a real, disclosed
   bias: an image is only reachable if its name or short_description
   matches at least one letter query well enough to rank in that letter's
   top `SEARCH_PAGE_SIZE` results by pull_count. In practice this excludes
   moderately-popular images with very short/common names that are
   permanently crowded out of every letter's top page by more-pulled
   images sharing that letter — a real long-tail exclusion, not a claim of
   true global completeness.

Every raw HTTP response is saved verbatim, once, with retrieval metadata
(URL, timestamp, HTTP status) alongside it. Nothing here fabricates a
missing value — a failed request is logged and skipped, never guessed.
"""
import json
import pathlib
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone

RAW_DIR = pathlib.Path(__file__).resolve().parents[2] / "data" / "raw" / "dockerhub"
RAW_DIR.mkdir(parents=True, exist_ok=True)

SEARCH_PAGE_SIZE = 100
REQUEST_DELAY_SECONDS = 0.6  # polite pacing against an unauthenticated public API; no documented quota was found, so this is a conservative, disclosed choice, not a measured limit.

ALPHABET = "abcdefghijklmnopqrstuvwxyz"


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def fetch(url, dest_stub):
    """GET url, save raw body + metadata under dest_stub.json/.meta.json.
    Returns parsed JSON on success, None on failure (logged, not fabricated)."""
    raw_path = RAW_DIR / f"{dest_stub}.json"
    meta_path = RAW_DIR / f"{dest_stub}.meta.json"
    if raw_path.exists() and meta_path.exists():
        # Already collected in a previous run — respect the cache, per the
        # mission's quota-management rule, rather than re-fetching.
        return json.loads(raw_path.read_text())

    req = urllib.request.Request(url, headers={"User-Agent": "trust-revocation-gap-research/1.0"})
    meta = {"url": url, "requested_at": now_iso()}
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read()
            meta["http_status"] = resp.status
    except urllib.error.HTTPError as e:
        meta["http_status"] = e.code
        meta["error"] = str(e)
        meta_path.write_text(json.dumps(meta, indent=2))
        print(f"FAILED {url}: HTTP {e.code}", file=sys.stderr)
        return None
    except Exception as e:
        meta["error"] = str(e)
        meta_path.write_text(json.dumps(meta, indent=2))
        print(f"FAILED {url}: {e}", file=sys.stderr)
        return None

    raw_path.write_bytes(body)
    meta_path.write_text(json.dumps(meta, indent=2))
    time.sleep(REQUEST_DELAY_SECONDS)
    return json.loads(body)


def fetch_all_library_images():
    images = []
    url = "https://hub.docker.com/v2/repositories/library/?page_size=100"
    page = 1
    while url:
        data = fetch(url, f"library_page_{page}")
        if data is None:
            break
        for r in data.get("results", []):
            images.append({
                "repo_name": r["name"],  # library images are addressed bare, e.g. "nginx"
                "pull_count": r.get("pull_count", 0),
                "star_count": r.get("star_count", 0),
                "category": "official",
                "source_query": "library_namespace_full_enumeration",
            })
        url = data.get("next")
        page += 1
    return images


def fetch_popular_by_letter_sweep():
    by_name = {}
    for letter in ALPHABET:
        url = (
            "https://hub.docker.com/v2/search/repositories/"
            f"?query={letter}&page_size={SEARCH_PAGE_SIZE}&ordering=-pull_count"
        )
        data = fetch(url, f"search_{letter}")
        if data is None:
            continue
        for r in data.get("results", []):
            name = r["repo_name"]
            if r.get("is_official"):
                continue  # already covered by the full library enumeration
            entry = by_name.get(name)
            if entry is None or r.get("pull_count", 0) > entry["pull_count"]:
                by_name[name] = {
                    "repo_name": name,
                    "pull_count": r.get("pull_count", 0),
                    "star_count": r.get("star_count", 0),
                    "category": "popular_nonofficial",
                    "source_query": f"letter_sweep:{letter}",
                }
    return list(by_name.values())


def main():
    official = fetch_all_library_images()
    print(f"official (library) images: {len(official)}", file=sys.stderr)

    popular = fetch_popular_by_letter_sweep()
    print(f"popular non-official candidates (deduped across letters): {len(popular)}", file=sys.stderr)

    popular.sort(key=lambda x: -x["pull_count"])

    corpus = official + popular
    corpus.sort(key=lambda x: -x["pull_count"])

    out = {
        "generated_at": now_iso(),
        "method": "docker_hub_public_api: full library-namespace enumeration + 26-letter search sweep ordered by pull_count",
        "official_count": len(official),
        "popular_candidate_count": len(popular),
        "total_candidates": len(corpus),
        "images": corpus,
    }
    out_path = RAW_DIR / "corpus_candidates.json"
    out_path.write_text(json.dumps(out, indent=2))
    print(f"wrote {out_path} with {len(corpus)} candidate images", file=sys.stderr)


if __name__ == "__main__":
    main()
