#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""One reserved, empty Azure disk. One real 128 -> 256 GiB PATCH. No Blob access."""
import os
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "storage")]
import csi_check
import live
import monitor as mon
import pod
import receipt
from blob import Fault, check, sha
from collector import folder, local, pack, scope
from safety import GIB, NS, claim_size, policy

BASE = Path("/buffer")
LOG = BASE / "qualification"
STOP = LOG / "pressure"
IDS = scope("synthetic", "v1", "storage", "pressure", "one")


def bound(v):
    check(os.environ["POD_NAME"] == pod.NAME and os.environ["TRG_GIT_SHA"] == v["TRG_COMMIT"]
          and os.environ.get("TRG_CLAIM") == pod.PVC, "pod_or_build")
    pod_obj = mon.kube(f"/api/v1/namespaces/{NS}/pods/{pod.NAME}")
    spec = pod_obj["spec"]
    c = spec["containers"][0]
    check(pod_obj["metadata"]["uid"] == os.environ["POD_UID"] and
          not pod_obj["metadata"].get("deletionTimestamp") and
          spec["restartPolicy"] == "Never" and spec["serviceAccountName"] == pod.SA and
          not spec.get("initContainers") and not spec.get("ephemeralContainers") and
          len(spec["containers"]) == 1 and c["name"] == "collector" and
          c["image"] == v["TRG_IMAGE"] and c["command"] == pod.COMMAND and not c.get("args"), "wrong_pod")
    sc, claim, pv = mon.topology()
    check(sc["parameters"].get("fsType") == "ext4" and sc["parameters"].get("cachingMode") == "None"
          and not mon.in_block() and not mon.state("stop.json"), "unexpected_workload")
    return [sha(obj["metadata"]["uid"].encode()) for obj in (sc, claim, pv)] + [
        sha(pv["spec"]["csi"]["volumeHandle"].lower().encode())]


def projection(usage, largest, peak):
    # Exceed the critical one-hour projection by 128 MiB, with no data load.
    needed = (3 * usage["total"] + 3) // 4 + GIB // 8 - usage["used"] - largest
    synthetic_peak = (needed + 3599) // 3600
    check(synthetic_peak > peak, "already_critical")
    choice = policy(**usage, largest_bytes=largest, peak_bps=synthetic_peak, growth_bps=0,
                    pressure=False, healthy=True, active=False, budget_gib=256, current_gib=128)
    check(choice["mode"] == "resize" and choice["critical"] and choice["target_gib"] == 256, "projection")
    return synthetic_peak


def sample(snapshot):
    before = csi_check.inspect(False)
    check(snapshot[1] == before["pvc_uid_sha256"] and snapshot[3] == before["disk_key_sha256"], "disk_changed")
    return before


def expand(out, v, snapshot):
    start = time.monotonic()
    largest, peak = int(v["TRG_LARGEST_BYTES"]), int(v["TRG_PEAK_BPS"])
    simulated = projection(mon.usage(), largest, peak)
    check(not mon.state("watch.json") and not mon.in_block() and not mon.state("resize.json")
          and bound(v) == snapshot, "not_idle")
    out.update(synthetic_peak_bps=simulated, largest_bytes=largest, initial_peak_bps=peak)
    # Call the same policy, lock, UID/RV tests and PATCH as the collector.
    with patch.dict(os.environ, {"TRG_PEAK_BPS": str(simulated)}):
        row = mon.status()
    check(row["mode"] == "resize" and row["critical"] and row["resize_requested_gib"] == 256
          and row["hold_next"] and mon.state("resize.json")["target"] == 256, "patch_unconfirmed")
    out.update(requested=row)
    local(LOG / "requested.json", pack(row))
    print(pack(dict(stage="resize_requested", at_ns=row["sample_ns"], target_gib=256)).decode(), flush=True)
    # No second authorization. If the reply is ambiguous the fence stays and
    # a human inspects the original disk. Never issue another resize here.
    polls = 0
    with patch.dict(os.environ, {"TRG_APPROVED_MAX_GIB": "0"}):
        while time.monotonic() - start < 480:
            time.sleep(5)
            polls += 1
            check(bound(v) == snapshot and mon.state("resize.json"), "fence_changed")
            try:
                row = mon.status()
            except Fault as exc:
                if exc.code != "mount_capacity":
                    raise
                continue
            check(row["mode"] == "continue" and row["expanded_gib"] == 256 and row["flush_read_ns"] > 0
                  and not mon.state("resize.json") and bound(v) == snapshot, "postcheck")
            out.update(expanded=row, elapsed_ms=int((time.monotonic() - start) * 1000), polls=polls)
            return
    raise Fault("resize_timeout")


def rejected(fn, reason):
    try:
        fn()
    except Fault as exc:
        check(exc.code == reason, "unexpected_rejection")
        return
    raise Fault("accepted_after_stop")


def verify_stop():
    with patch.object(mon, "ROOT", STOP):
        check(mon.active() == IDS and not mon.threshold(mon.usage(), 75), "real_pressure")
        marker = mon.state("stop.json")
        incident = mon.state("incidents/" + sha(pack(IDS)) + ".json")
        check(marker["reason"] == "capacity" and marker["active"] and incident["ids"] == IDS
              and incident["status"] == "incomplete" and incident["reason"] == "capacity", "not_persisted")
        rejected(lambda: live.producer_ok(IDS), "interrupted")
        return dict(stop=marker, incomplete=incident["status"], producer_blocked=True)


def stop_challenge(root, healthy):
    root.mkdir(mode=0o700)
    with patch.object(mon, "ROOT", root):
        for d in ("incidents", "metrics", "telemetry"):
            folder(root / d)
        mon.replace_state("watch.json", healthy)
        mon.replace_state("active.json", dict(ids=IDS))
        live.producer_ok(IDS)
        actual = mon.usage()
        check(not mon.threshold(actual, 60), "real_pressure")
        simulated = dict(actual, used=(85 * actual["total"] + 99) // 100)
        with patch.object(mon, "usage", return_value=simulated), patch.object(
                mon, "kube", side_effect=AssertionError) as api:
            row = mon.status()
            check(row["interrupt"] and row["mode"] == "protect" and row["hold_next"]
                  and row["urgent"] and api.call_count == 0, "protection")
        result = verify_stop()
        rejected(mon.ready, "hold")
        result.update(used_real=actual["used"], used_injected=simulated["used"],
                      total=actual["total"], api_requests=api.call_count, mode=row["mode"])
        return result


def perform(out):
    v = pod.values(os.environ)
    out.update(commit=v["TRG_COMMIT"], image_digest=v["TRG_IMAGE"].split("@")[1],
               pod_uid_sha256=sha(os.environ["POD_UID"].encode()))
    mon.environment()
    # Only a new disk with no workload data may run this qualification.
    check({x.name for x in BASE.iterdir()} <= {"lost+found", "incidents", "metrics", "telemetry"}
          and all(not any((BASE / d).iterdir()) for d in ("incidents", "metrics", "telemetry")), "not_empty")
    initial = bound(v)
    LOG.mkdir(mode=0o700)
    out["before_ids"] = initial
    out["before"] = sample(initial)
    check(out["before"]["requested_gib"] == 128, "initial_size")
    local(LOG / "before.json", pack(out["before"]))
    print(pack(dict(stage="before", requested_gib=128, total=out["before"]["total"])).decode(), flush=True)
    expand(out, v, initial)
    out["after"] = sample(initial)
    out["after_ids"] = bound(v)
    check(initial == out["after_ids"] and out["after"]["requested_gib"] == 256, "identity_drift")
    local(LOG / "after.json", pack(out["after"]))
    out["pressure"] = stop_challenge(STOP, out["expanded"])
    child = subprocess.run([sys.executable, "-I", "-B", "-S", str(Path(__file__).resolve()), "read-stop"],
                           capture_output=True, timeout=10)
    check(child.returncode == 0 and child.stdout == b"persisted\n", "reader_failed")
    check(not mon.in_block() and not mon.state("stop.json") and not mon.state("resize.json"), "production_marker")
    out.update(reader_process=True, end_utc_ns=time.time_ns(), passed=True)
    receipt.verify(out)


def main():
    os.umask(0o077)
    if sys.argv[1:] == ["read-stop"]:
        try:
            verify_stop()
            print("persisted")
            return 0
        except Exception:
            return 1
    result = dict(schema="trg.aks.buffer/1", start_utc_ns=time.time_ns(), passed=False)
    try:
        check(len(sys.argv) == 1, "argument")
        perform(result)
        local(LOG / "receipt.json", pack(result))
    except Exception as exc:
        result.update(passed=False, reason=exc.code if isinstance(exc, Fault) else "unverified",
                      end_utc_ns=time.time_ns())
    print(pack(result).decode(), flush=True)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
