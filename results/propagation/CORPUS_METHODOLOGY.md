# Corpus sampling methodology and disclosed biases

Produced by `scripts/phase2/collect_corpus.py` + `scripts/phase2/resolve_corpus_digests.py`. This document restates what the code does in prose, for the paper's Methods section — the code is the actual specification; this is the human-readable summary.

## Sampling strategy

1. **Official images**: the full Docker Hub `library` namespace, enumerated exhaustively via `GET https://hub.docker.com/v2/repositories/library/` (paginated). 180 images at collection time. Zero cherry-picking — every official image is included.
2. **Popular non-official images**: Docker Hub's public search API (`/v2/search/repositories/`) does not offer a true unfiltered "top N by pulls" endpoint — an empty query returns zero results. To approximate a global popularity ranking without the author hand-picking technology categories (which would itself be a bias), the script sweeps all 26 single-letter queries (`a` through `z`) with `ordering=-pull_count`, unions the results across letters (deduplicated by repository name, keeping the highest observed `pull_count`), and sorts the union by `pull_count` descending.

## Final selection

- All 180 official images (target met exactly).
- Top 120 non-official images by `pull_count` from the letter-sweep union (1,916 candidates after dedup).
- 300 candidates total submitted for digest resolution via `crane digest <image>:latest`.
- **274 resolved successfully** (26 failed — see `data/raw/dockerhub/digests.jsonl` for each failure's exact `crane` error; the dominant cause was images without a `latest` tag or since-removed repositories). Final corpus: **274 images**, comfortably above the mission's 200-image floor.

## Disclosed biases

1. **Docker Hub only.** No GHCR, Quay, or cloud-provider registries are represented in the corpus population statistics (Phase 1's operator smoke test used one GHCR/Chainguard image and one Docker Hub image, but those are not part of this corpus — they were an operator functional test, not a measurement sample). This is a real, single-registry bias: Docker Hub's official/popular population skews toward general-purpose OSS infrastructure images and away from cloud-native/Kubernetes-ecosystem images that are more often published to GHCR or Quay.
2. **`latest`-tag bias.** Every image was resolved at its `latest` tag. For images that pin `latest` to an old release (a known anti-pattern some projects deliberately avoid), this corpus's vulnerability findings reflect whatever `latest` happens to point to at collection time (2026-08-08/09), not necessarily the most security-current release of that project.
3. **Letter-sweep coverage gap.** The alphabet-sweep union can permanently miss a moderately-popular image whose name/description matches common letters that are already dominated, for every one of those letters, by more-pulled images — i.e. a real long-tail exclusion of some mid-popularity images. Official images are unaffected (fully enumerated, not searched).
4. **Popularity ≠ security representativeness.** Pull count reflects usage, not security posture. A corpus built this way is representative of "what people actually run", which is the correct population for a TRG measurement study (the gap matters in proportion to actual exposure), but it is not a random sample of "all container images" in any formal statistical sense.
5. **English-language / Docker-Hub-search-relevance bias.** The search API's relevance ranking is opaque (not documented by Docker Hub); the letter-sweep's coverage is whatever that undocumented relevance function surfaces, not a transparent ranking rule the paper can fully re-derive independently of re-running the same query against Docker Hub's live index.

## Reproducibility

Every raw API response this selection is built from is saved verbatim under `data/raw/dockerhub/` with retrieval timestamps (`*.meta.json` sidecars). `data/raw/dockerhub/corpus_candidates.json` is the full 2,096-candidate union before selection; `data/raw/dockerhub/corpus_final.json` is the final 274-image corpus with resolved digests. Re-running `collect_corpus.py` after this document was written will not reproduce byte-identical output, because Docker Hub's live pull counts and repository population change continuously — this is disclosed as a property of measuring a live system, not a flaw in the method.
