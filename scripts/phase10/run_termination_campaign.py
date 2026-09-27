#!/usr/bin/env python3
"""trg-v5-termination: RQ2/RQ3 end-to-end trials under three workload
termination profiles (default 30 s grace with a SIGTERM-ignoring `sleep`,
terminationGracePeriodSeconds: 0, and a SIGTERM-handling process with the
default grace period). Profiles are interleaved round by round in a seeded
random order so that slow drift of the host does not bias one profile.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import platform
import random
import subprocess
import sys
from datetime import datetime, timezone

BASE = pathlib.Path(__file__).resolve().parent.parent.parent
RUNNER = BASE / "scripts" / "phase10" / "run_digest_postcondition_experiment.py"
PROFILES = ["default", "grace0", "sigterm"]
KUBECTL = ["kubectl", "--context", "kind-trustgap"]


def sh(args: list[str]) -> str:
    r = subprocess.run(args, capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else f"ERROR: {r.stderr.strip()}"


def environment() -> dict:
    nodes = json.loads(sh(KUBECTL + ["get", "nodes", "-o", "json"]))["items"]
    op_pod = json.loads(sh(KUBECTL + ["-n", "operator-system", "get", "pod", "-o", "json"]))["items"][0]
    mem_kib = int(next(l for l in open("/proc/meminfo") if l.startswith("MemTotal")).split()[1])
    cpu = next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "")
    return {
        "git_commit": sh(["git", "-C", str(BASE), "rev-parse", "HEAD"]),
        "git_dirty_paths": sh(["git", "-C", str(BASE), "status", "--porcelain"]).splitlines(),
        "kubernetes": {
            "context": "kind-trustgap",
            "versions": sh(KUBECTL + ["version", "-o", "json"]),
            "nodes": [{
                "name": n["metadata"]["name"],
                "kubelet": n["status"]["nodeInfo"]["kubeletVersion"],
                "container_runtime": n["status"]["nodeInfo"]["containerRuntimeVersion"],
                "kernel": n["status"]["nodeInfo"]["kernelVersion"],
                "os_image": n["status"]["nodeInfo"]["osImage"],
            } for n in nodes],
        },
        "kind_version": sh(["kind", "version"]),
        "docker_server_version": sh(["docker", "version", "--format", "{{.Server.Version}}"]),
        "operator": {
            "image": op_pod["spec"]["containers"][0]["image"],
            "running_image_id": op_pod["status"]["containerStatuses"][0]["imageID"],
            "args": op_pod["spec"]["containers"][0].get("args", []),
            "max_concurrent_reconciles": 1,
        },
        "host": {
            "cpu": cpu,
            "logical_cpus": sh(["nproc"]),
            "ram_total_gib": round(mem_kib / 1024 / 1024, 2),
            "platform": platform.platform(),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=30)
    parser.add_argument("--seed", type=int, default=20260927)
    parser.add_argument("--campaign-id", default="trg-v5-termination")
    args = parser.parse_args()

    campaign_dir = BASE / "results" / "campaigns" / args.campaign_id
    campaign_dir.mkdir(parents=True, exist_ok=True)
    meta_path = campaign_dir / "campaign_metadata.json"
    if not meta_path.exists():
        meta = {
            "campaign_id": args.campaign_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "purpose": "Isolate the Pod termination grace period from the RQ2/RQ3 state-to-effective interval",
            "profiles": {
                "default": "busybox `sleep 3600` as PID 1 (ignores SIGTERM), default 30 s grace period",
                "grace0": "busybox `sleep 3600`, terminationGracePeriodSeconds: 0",
                "sigterm": "busybox `sh -c \"trap 'exit 0' TERM; sleep 3600 & wait\"`, default 30 s grace period",
            },
            "rounds": args.rounds,
            "order_seed": args.seed,
            "environment": environment(),
        }
        meta_path.write_text(json.dumps(meta, indent=2) + "\n")

    rng = random.Random(args.seed)
    order_log = campaign_dir / "run_order.jsonl"
    for rnd in range(1, args.rounds + 1):
        order = PROFILES[:]
        rng.shuffle(order)
        for profile in order:
            with order_log.open("a") as fh:
                fh.write(json.dumps({"round": rnd, "profile": profile,
                                     "started_at": datetime.now(timezone.utc).isoformat()}) + "\n")
            print(f"=== round {rnd}/{args.rounds} profile={profile}", file=sys.stderr, flush=True)
            subprocess.run([sys.executable, str(RUNNER), "--mode", "e2e", "--n", str(rnd),
                            "--termination-profile", profile, "--campaign-id", args.campaign_id], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
