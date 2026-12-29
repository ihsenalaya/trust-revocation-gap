# SPDX-License-Identifier: Apache-2.0
"""No workload, resize or Blob write. Optional ARM read of this CSI handle only."""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
import monitor as mon
from blob import Fault, UUID, check, raw, sha
from collector import pack
from safety import GIB, capacity, claim_size, mounted, tier


def arm_read(handle, requested):
    pattern = r"/subscriptions/" + UUID + r"/resourceGroups/[a-z0-9._()-]+/providers/Microsoft\.Compute/disks/[a-z0-9_.-]+"
    check(re.fullmatch(pattern, handle, re.I | re.A), "disk_handle")
    tenant, client = os.environ["AZURE_TENANT_ID"], os.environ["AZURE_CLIENT_ID"]
    check(re.fullmatch(UUID, tenant) and re.fullmatch(UUID, client), "identity")
    path = Path(os.environ["AZURE_FEDERATED_TOKEN_FILE"])
    check(path.is_absolute() and path.is_file() and path.stat().st_size <= 32768, "identity_file")
    form = urlencode(dict(client_id=client, grant_type="client_credentials",
                          scope="https://management.azure.com/.default",
                          client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                          client_assertion=path.read_text().strip()))
    status, _, reply = raw("POST", "login.microsoftonline.com", f"/{tenant}/oauth2/v2.0/token",
                           form.encode(), {"Content-Type": "application/x-www-form-urlencoded"}, limit=65536)
    check(status == 200, "identity")
    token = json.loads(reply)["access_token"]
    status, _, reply = raw("GET", "management.azure.com", handle + "?api-version=2026-03-02", None,
                           {"Authorization": "Bearer " + token})
    check(status == 200, "disk_read")
    obj = json.loads(reply)
    p = obj["properties"]
    encryption = p["encryption"]["type"]
    check(obj["id"].lower() == handle.lower() and obj["sku"]["name"] == "StandardSSD_LRS"
          and p["diskSizeGB"] == requested and p["provisioningState"] == "Succeeded"
          and p["diskState"] == "Attached" and encryption in (
              "EncryptionAtRestWithPlatformKey", "EncryptionAtRestWithCustomerKey",
              "EncryptionAtRestWithPlatformAndCustomerKeys"), "disk_unconfirmed")
    return encryption


def inspect(arm):
    mon.environment()
    with mon.lock():
        check(not mon.in_block() and not mon.state("resize.json"), "busy")
        sc, claim, pv = mon.topology()
        space = mon.usage()
        check(not mon.threshold(space, 60), "pressure")
        mounted(claim, pv, space)
        req = claim_size(claim)
        need = tier(int(os.environ["TRG_LARGEST_BYTES"]), int(os.environ["TRG_PEAK_BPS"]))
        check(req >= need, "undersized")
        affected, nodes = mon.node_pressure()
        check(affected == 0, "node_pressure")
        handle = pv["spec"]["csi"]["volumeHandle"]
        encryption = arm_read(handle, req) if arm else "not_observed"
        elapsed = mon.io_check()
        sc2, claim2, pv2 = mon.topology()
        mounted(claim2, pv2, mon.usage())
        check(all(a["metadata"]["uid"] == b["metadata"]["uid"] for a, b in
                  ((sc, sc2), (claim, claim2), (pv, pv2))) and claim_size(claim2) == req
              and handle == pv2["spec"]["csi"]["volumeHandle"], "changed")
        return dict(passed=True, observed_utc_ns=time.time_ns(), scope="no_workload", nodes=nodes,
                    disk_pressure=affected, disk_key_sha256=sha(handle.lower().encode()),
                    pvc_uid_sha256=sha(claim["metadata"]["uid"].encode()), driver=sc["provisioner"],
                    storage_class=sc["metadata"]["name"], sku_parameter=sc["parameters"]["skuName"],
                    access="ReadWriteOnce", reclaim_policy=sc["reclaimPolicy"],
                    expandable=sc["allowVolumeExpansion"], expansion_exercised=False,
                    min_gib=need, requested_gib=req,
                    bound_gib=capacity(claim["status"]["capacity"]["storage"]) // GIB,
                    arm_encryption=encryption, write_read_bytes=65536, io_ns=elapsed, **space)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--arm-sse", action="store_true")
    args = parser.parse_args()
    try:
        print(pack(inspect(args.arm_sse)).decode())
    except Exception as exc:
        print(json.dumps(dict(passed=False, reason=exc.code if isinstance(exc, Fault) else "csi_check")))
        sys.exit(1)
