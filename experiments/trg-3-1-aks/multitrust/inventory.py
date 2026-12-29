# SPDX-License-Identifier: Apache-2.0
"""Azure assembly only. Stdin is an ordered JSON array, stdout the frozen plan."""
import argparse
from collections import Counter
import json
import re
import sys


def unique(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key")
    return out


def require(test):
    if not test:
        raise ValueError("invalid inventory")


def profile(args, rows):
    require(type(rows) is list)
    require(1 <= args.qps <= 1000 and 1 <= args.burst <= 1000)
    if args.profile == "p3":
        require(len(rows) in (10, 20, 40, 80))
        require(args.strategy == "PeriodicUniform" and args.budget == 0 and args.mode == "native")
        tau, degraded, untrusted, action = 3, 15, 60, "evict"
        classes = {"Medium": len(rows)}
    else:
        require(len(rows) == 12 and args.budget in (120, 180))
        tau = (720 if args.strategy == "PeriodicUniform" else 1080) // args.budget
        degraded, untrusted, action = 1080 // args.budget, 120, "audit"
        classes = {"High": 4, "Medium": 4, "Low": 4}
    keys = {"namespace", "workload", "assessment", "image", "criticality"}
    label = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
    seen, targets = set(), []
    for row in rows:
        require(type(row) is dict and set(row) == keys)
        require(all(type(value) is str for value in row.values()))
        ns = row["namespace"]
        require(ns.startswith("trg31-") and ns != "trg31-system")
        require(re.fullmatch(label, ns) and re.fullmatch(label, row["workload"]))
        require(len(row["assessment"]) <= 253 and all(re.fullmatch(label, s) for s in row["assessment"].split(".")))
        require(re.fullmatch(r"[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}", row["image"]))
        digest = row["image"].split("@")[1]
        require(ns not in seen and digest not in seen)
        seen.update((ns, digest))
        targets.append(dict(row, degradedSeconds=degraded, untrustedSeconds=untrusted))
    require(Counter(row["criticality"] for row in rows) == classes)
    return dict(version=1, mode=args.mode, action=action, strategy=args.strategy,
                tauSeconds=tau, budgetPerMinute=args.budget, kubeQPS=args.qps,
                kubeBurst=args.burst, targets=targets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=["p3", "p5"])
    parser.add_argument("--strategy", choices=["PeriodicUniform", "Adaptive"], required=True)
    parser.add_argument("--budget", type=int, required=True, choices=[0, 120, 180])
    parser.add_argument("--mode", choices=["native", "controlled"], required=True)
    parser.add_argument("--qps", type=int, required=True)
    parser.add_argument("--burst", type=int, required=True)
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(2**20 + 1)
        require(len(raw) <= 2**20)
        result = profile(args, json.loads(raw, object_pairs_hook=unique))
    except (ValueError, RecursionError):
        parser.error("inventory rejected")
    print(json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False))


if __name__ == "__main__":
    main()
