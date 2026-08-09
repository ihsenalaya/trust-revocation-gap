#!/usr/bin/env python3
"""Phase 2 step 1b: select the final corpus from corpus_candidates.json and
resolve each image to a real, immutable digest via the real `crane` binary
(installed and version-pinned per CAPABILITIES.md).

Selection rule (deterministic, documented): ALL 180 official images +
the top 120 non-official images by pull_count from the candidate list,
for a target of 300 — comfortably above the mission's 200-image floor,
leaving margin for images whose digest resolution fails (e.g. a tag
renamed/removed since the candidate list was built) without dropping
below 200 usable images.

Every digest resolution is a real subprocess call to `crane digest`,
logged with its own timestamp in digests.jsonl (append-only, so a
re-run resumes rather than re-querying registries already resolved).
A failed resolution is recorded as a failure and the image is dropped
from the final corpus — never assigned a guessed digest.
"""
import json
import pathlib
import subprocess
import sys
from datetime import datetime, timezone

BASE = pathlib.Path(__file__).resolve().parents[2]
RAW_DIR = BASE / "data" / "raw" / "dockerhub"
DIGESTS_LOG = RAW_DIR / "digests.jsonl"
TARGET_OFFICIAL = 180
TARGET_POPULAR = 120


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def load_already_resolved():
    resolved = {}
    if DIGESTS_LOG.exists():
        for line in DIGESTS_LOG.read_text().splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            resolved[rec["repo_name"]] = rec
    return resolved


def resolve_digest(repo_name, tag="latest"):
    ref = f"{repo_name}:{tag}"
    try:
        out = subprocess.run(
            ["crane", "digest", ref],
            capture_output=True, text=True, timeout=30,
        )
    except Exception as e:
        return {"repo_name": repo_name, "ref": ref, "ok": False, "error": str(e), "resolved_at": now_iso()}
    if out.returncode != 0:
        return {"repo_name": repo_name, "ref": ref, "ok": False, "error": out.stderr.strip(), "resolved_at": now_iso()}
    digest = out.stdout.strip()
    return {"repo_name": repo_name, "ref": ref, "digest": digest, "ok": True, "resolved_at": now_iso()}


def main():
    candidates = json.loads((RAW_DIR / "corpus_candidates.json").read_text())["images"]
    official = [c for c in candidates if c["category"] == "official"][:TARGET_OFFICIAL]
    popular = [c for c in candidates if c["category"] == "popular_nonofficial"][:TARGET_POPULAR]
    selection = official + popular
    print(f"selected {len(official)} official + {len(popular)} popular = {len(selection)} candidates for digest resolution", file=sys.stderr)

    resolved = load_already_resolved()
    log_fh = DIGESTS_LOG.open("a")

    final_corpus = []
    n_ok, n_fail, n_cached = 0, 0, 0
    for c in selection:
        name = c["repo_name"]
        if name in resolved:
            rec = resolved[name]
            n_cached += 1
        else:
            rec = resolve_digest(name)
            log_fh.write(json.dumps(rec) + "\n")
            log_fh.flush()
            if rec["ok"]:
                n_ok += 1
                print(f"OK   {name} -> {rec['digest'][:19]}...", file=sys.stderr)
            else:
                n_fail += 1
                print(f"FAIL {name}: {rec.get('error','')[:80]}", file=sys.stderr)

        if rec.get("ok"):
            final_corpus.append({**c, "digest": rec["digest"], "ref": rec["ref"]})

    log_fh.close()
    print(f"resolved this run: ok={n_ok} fail={n_fail}; from cache: {n_cached}", file=sys.stderr)
    print(f"final corpus size: {len(final_corpus)}", file=sys.stderr)

    out = {
        "generated_at": now_iso(),
        "selection_rule": f"all official (target {TARGET_OFFICIAL}) + top {TARGET_POPULAR} popular_nonofficial by pull_count",
        "final_corpus_size": len(final_corpus),
        "images": final_corpus,
    }
    out_path = RAW_DIR / "corpus_final.json"
    out_path.write_text(json.dumps(out, indent=2))
    print(f"wrote {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
