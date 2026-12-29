# SPDX-License-Identifier: Apache-2.0
"""Integer accounting, binary GiB. Separate decisions from the Kubernetes adapter."""
from blob import check
import re

GIB = 1 << 30
TIERS = tuple(64 * 2**p for p in range(10))
DRIVER = "disk.csi.azure.com"
CLASS = "trg-standard-retain"
NS = "trg-aks-system"


def tier(largest_bytes, peak_bps):
    check(type(largest_bytes) is int and largest_bytes > 0 and type(peak_bps) is int
          and peak_bps > 0, "missing_budget_inputs")
    base = max(64 * GIB, 2 * largest_bytes + 3600 * peak_bps)
    # Reserve at least 30% of total provisioned space, never round down.
    for gib in TIERS:
        if gib * GIB * 7 >= 10 * base:
            return gib
    raise ValueError("outside_tiers")


def capacity(q):
    match = re.fullmatch("([1-9][0-9]*)(Ki|Mi|Gi|Ti)?", str(q))
    check(match, "quantity")
    return int(match[1]) << {None: 0, "Ki": 10, "Mi": 20, "Gi": 30, "Ti": 40}[match[2]]


def policy(used, total, used_inodes, inodes, growth_bps, peak_bps, largest_bytes,
           *, pressure, active, healthy, budget_gib, current_gib):
    check(total > 0 and inodes > 0 and 0 <= used <= total and 0 <= used_inodes <= inodes
          and current_gib in TIERS, "capacity")
    peak = max(growth_bps, peak_bps)
    forecast = used + largest_bytes + 3600 * peak
    critical = 4 * forecast >= 3 * total
    warn = 5 * used >= 3 * total or 5 * used_inodes >= 3 * inodes
    fast = 4 * used >= 3 * total or 4 * used_inodes >= 3 * inodes
    protect = 20 * used >= 17 * total or 20 * used_inodes >= 17 * inodes
    required = tier(largest_bytes, peak_bps)
    expand = warn or critical or current_gib < required
    target = next((t for t in TIERS if t > current_gib and t >= required and
                   t * GIB * 7 >= 10 * forecast), None)
    if protect:
        mode = "protect"
    elif pressure or not healthy:
        mode = "hold"
    elif expand:
        mode = "defer" if active else ("resize" if target and budget_gib >= target else "standby")
    else:
        mode = "continue"
    return dict(mode=mode, hold_next=bool(expand or pressure or not healthy), urgent=fast,
                interrupt=protect, projected_bytes=forecast, critical=critical,
                required_gib=required, target_gib=target if expand else None)


def valid_class(sc):
    check(sc["metadata"]["name"] == CLASS and sc["provisioner"] == DRIVER
          and sc["parameters"]["skuName"] == "StandardSSD_LRS" and sc["reclaimPolicy"] == "Retain"
          and sc["allowVolumeExpansion"] is True and sc["volumeBindingMode"] == "WaitForFirstConsumer",
          "storage_class")


def claim_size(claim):
    obj = claim["metadata"]
    spec = claim["spec"]
    check(obj["namespace"] == NS and obj["uid"] and obj["resourceVersion"] and not obj.get("deletionTimestamp")
          and obj["name"] in ("trg-buffer", "trg-reserve") and spec["storageClassName"] == CLASS
          and spec["accessModes"] == ["ReadWriteOnce"] and spec["volumeMode"] == "Filesystem"
          and claim["status"]["phase"] == "Bound", "pvc")
    requested = capacity(spec["resources"]["requests"]["storage"])
    check(requested % GIB == 0 and requested // GIB in TIERS, "wrong_tier")
    return requested // GIB


def change_request(sc, claim, choice, budget, *, active):
    valid_class(sc)
    old = claim_size(claim)
    target = choice["target_gib"]
    check(not active and choice["mode"] == "resize" and target in TIERS and old < target <= budget,
          "resize_forbidden")
    check(capacity(claim["status"]["capacity"]["storage"]) == old * GIB and
          not any(c.get("status") == "True" for c in claim["status"].get("conditions", [])), "resize_pending")
    md = claim["metadata"]
    path = "/spec/resources/requests/storage"
    return [dict(op="test", path="/metadata/uid", value=md["uid"]),
            dict(op="test", path="/metadata/resourceVersion", value=md["resourceVersion"]),
            dict(op="test", path=path, value=claim["spec"]["resources"]["requests"]["storage"]),
            dict(op="replace", path=path, value=f"{target}Gi")]


def mounted(claim, pv, stats, *, previous_size=0):
    size = claim_size(claim) * GIB
    spec = pv["spec"]
    md = claim["metadata"]
    ref = spec["claimRef"]
    check(pv["metadata"]["name"] == claim["spec"]["volumeName"] and pv["status"]["phase"] == "Bound"
          and not pv["metadata"].get("deletionTimestamp") and
          (ref["namespace"], ref["name"], ref["uid"]) == (NS, md["name"], md["uid"])
          and spec["persistentVolumeReclaimPolicy"] == "Retain" and spec["storageClassName"] == CLASS
          and spec["csi"]["driver"] == DRIVER and spec["csi"]["volumeHandle"]
          and spec["accessModes"] == ["ReadWriteOnce"] and spec["volumeMode"] == "Filesystem",
          "pv_identity")
    check(not any(c.get("status") == "True" for c in claim["status"].get("conditions", []))
          and capacity(claim["status"]["capacity"]["storage"]) >= size
          and capacity(spec["capacity"]["storage"]) >= size
          and stats["total"] > previous_size and size * 9 <= stats["total"] * 10
          and stats["total"] <= size, "mount_capacity")
    return size
