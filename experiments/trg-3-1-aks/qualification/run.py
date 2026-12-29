#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Explicit inventory or one preauthorized CSI qualification. Azure ACI only."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inventory
from aks import Halt, Session, need, serial, sha

SCHEMA = "trg.aks.qualification/1"


def sealed(env, current):
    # The independent gate supplies bytes already read back from both stores.
    # A digest alone neither proves authorization nor replaces those two reads.
    raw = base64.b64decode(env["TRG_INVENTORY_B64"], validate=True)
    old = json.loads(raw)
    need(sha(raw) == env["TRG_INVENTORY_RECEIPT_SHA256"] and raw == serial(old), "inventory_bytes")
    digest = old.pop("result_sha256")
    need(digest == sha(old) and old["schema"] == SCHEMA and old["mode"] == "inventory"
         and old["passed"] is True and old["started_utc_ns"] <= old["end_utc_ns"]
         and 0 <= time.time_ns()-old["end_utc_ns"] < 3600*10**9, "inventory_expired_or_invalid")
    for field in ("inventory_sha256", "cluster_sha256", "cluster_uid_sha256", "system_uid_sha256"):
        need(old[field] == current[field], "inventory_changed")
    need(env["TRG_INVENTORY_SHA256"] == current["inventory_sha256"], "wrong_approval")
    return sha(raw)


def perform(mode, out):
    client = Session()
    out.update(client.cluster)
    out.update(audit=client.audit)
    data = inventory.parse(client.invoke("inventory", inventory.script()))
    out.update(inventory.review(data, client.cluster, os.environ["ARM_SUBSCRIPTION_ID"]))
    admission = out["admission"]
    need(all(ok is True for name, ok in admission.items() if name != "bootstrap_ok"), "inventory_refused")
    if mode == "qualify":
        need(admission["bootstrap_ok"], "insufficient_authorization")
        out["inventory_receipt_sha256"] = sealed(os.environ, out)
        system = next(n[1] for n in data["ns"] if n[0] == "kube-system")
        import recipe
        recipe.apply(client, system, out)
    need(client.identity() == client.cluster, "cluster_changed")
    out.update(passed=True)


def persist(result, path):
    result.update(end_utc_ns=time.time_ns())
    result["result_sha256"] = sha(result)
    if path:
        try:
            with path.open("xb") as f:
                f.write(serial(result))
                f.flush()
                os.fsync(f.fileno())
        except Exception:
            result.pop("result_sha256")
            result.update(passed=False, reason="receipt_save_failed")
            result["result_sha256"] = sha(result)
    print(serial(result).decode(), flush=True)
    return 0 if result["passed"] is True else 1


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["inventory", "qualify"])
    parser.add_argument("receipt", nargs="?", type=Path)
    args = parser.parse_args()
    result = dict(started_utc_ns=time.time_ns(), schema=SCHEMA, mode=args.mode,
                  passed=False, external_stop_required=True)
    path = None
    try:
        if args.receipt:
            p = args.receipt
            root = Path("/dev/shm")
            need(root.is_mount() and p.parent == root and re.fullmatch("[a-z0-9._-]+[.]json", p.name)
                 and not p.is_symlink() and not p.exists(), "unsafe_receipt")
            path = p
        perform(args.mode, result)
    except Halt as e:
        result.update(reason=str(e))
    except TimeoutError:
        result.update(reason="timeout")
    except Exception:
        result.update(reason="unverified")
    return persist(result, path)


if __name__ == "__main__":
    sys.exit(main())
