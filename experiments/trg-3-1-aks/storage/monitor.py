# SPDX-License-Identifier: Apache-2.0
"""AKS PVC watchdog and CSI expansion. Never schedules or deletes a volume."""
import argparse
import contextlib
import fcntl
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from blob import Fault, check, sha
from collector import durable, folder, local, pack, unpack
from safety import CLASS, NS, GIB, TIERS, change_request, claim_size, mounted, policy, tier, valid_class

ROOT = Path("/buffer")
SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
PERIOD = 60


def target():
    name = os.environ.get("TRG_CLAIM")
    check(name in ("trg-buffer", "trg-reserve"), "pvc")
    return name


def environment():
    check(ROOT.is_mount() and not ROOT.is_symlink() and ROOT.stat().st_dev != Path("/").stat().st_dev,
          "not_data_disk")
    check((SA / "namespace").read_text().strip() == NS, "namespace")
    target()
    for name in ("telemetry", "metrics", "incidents"):
        folder(ROOT / name)


def kube(endpoint, patch=None):
    ctx = ssl.create_default_context(cafile=str(SA / "ca.crt"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection("kubernetes.default.svc", 443, timeout=5, context=ctx)
    try:
        headers = {"Authorization": "Bearer " + (SA / "token").read_text().strip()}
        if patch is not None:
            check(endpoint == "/api/v1/namespaces/" + NS + "/persistentvolumeclaims/" + target(), "wrong_patch")
            headers["Content-Type"] = "application/json-patch+json"
        conn.request("GET" if patch is None else "PATCH", endpoint,
                     None if patch is None else pack(patch), headers)
        res = conn.getresponse()
        check(res.status == 200, "kubernetes")
        return json.loads(res.read(16 * 1024**2))
    except Fault:
        raise
    except Exception:
        raise Fault("kubernetes") from None
    finally:
        conn.close()


def topology():
    ns = "/api/v1/namespaces/" + NS
    pod = kube(ns + "/pods/" + os.environ["POD_NAME"])
    check(pod["metadata"]["uid"] == os.environ["POD_UID"] and
          pod["spec"]["serviceAccountName"] == "trg-collector", "pod_identity")
    check(any(v["name"] == "buffer" and v.get("persistentVolumeClaim", {}).get("claimName") == target()
              for v in pod["spec"]["volumes"]) and any(c["name"] == "collector" and
              any(m["name"] == "buffer" and m["mountPath"] == str(ROOT) and not m.get("subPath")
                  and not m.get("subPathExpr") and not m.get("readOnly")
                  for m in c.get("volumeMounts", [])) for c in pod["spec"]["containers"]), "pod_mount")
    sc = kube("/apis/storage.k8s.io/v1/storageclasses/" + CLASS)
    valid_class(sc)
    pvc = kube(ns + "/persistentvolumeclaims/" + target())
    claim_size(pvc)
    pv = kube("/api/v1/persistentvolumes/" + pvc["spec"]["volumeName"])
    return sc, pvc, pv


def node_pressure():
    result = kube("/api/v1/nodes?limit=250")
    nodes = result["items"]
    check(nodes and not result["metadata"].get("continue"), "partial_nodes")
    n = 0
    for node in nodes:
        c = {s["type"]: s["status"] for s in node["status"]["conditions"]}
        if c.get("DiskPressure") != "False" or c.get("Ready") != "True":
            n += 1
    return n, len(nodes)


def usage():
    v = os.statvfs(ROOT)
    return dict(total=v.f_blocks * v.f_frsize, used=(v.f_blocks - v.f_bavail) * v.f_frsize,
                inodes=v.f_files, used_inodes=v.f_files - v.f_favail)


def threshold(s, percent):
    return any(s[k] * 100 >= percent * s[m] for k, m in (("used", "total"), ("used_inodes", "inodes")))


def io_check():
    data = secrets.token_bytes(65536)
    name = ROOT / (".write-read-" + secrets.token_hex(10))
    start = time.monotonic_ns()
    local(name, data)
    check(name.read_bytes() == data, "write_probe")
    elapsed = time.monotonic_ns() - start
    name.unlink()  # random liveness challenge only, never evidence
    durable(ROOT)
    return elapsed


@contextlib.contextmanager
def lock():
    with (ROOT / "boundary.lock").open("a+b") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def replace_state(name, result):
    temp = ROOT / (".state-" + secrets.token_hex(10))
    local(temp, pack(result))
    os.replace(temp, ROOT / name)
    durable(ROOT)


def state(name):
    p = ROOT / name
    return unpack(p.read_bytes()) if p.is_file() else {}


def active():
    return state("active.json").get("ids")


def in_block():
    return bool(active() or state("block.json"))


def interrupt(reason):
    # Independent of the producer's network transfers and API availability.
    ids = active()
    if ids:
        k = sha(pack(ids))
        path = ROOT / "incidents" / (k + ".json")
        if not path.exists():
            local(path, pack(dict(status="incomplete", ids=ids, reason=reason, at_ns=time.time_ns())))
    replace_state("stop.json", dict(reason=reason, active=bool(ids), at_ns=time.time_ns()))


def transfer(method, status, elapsed_ns, length):
    now = time.time_ns()
    p = ROOT / "metrics" / f"{now // (60 * 10**9)}.jsonl"
    row = pack([now, method, status, elapsed_ns, length]) + b"\n"
    with p.open("ab", buffering=0) as f:
        check(f.write(row) == len(row), "metric_write")


def metrics(now):
    n = errors = writes = maximum = 0
    for minute in [now // (60 * 10**9) - 1, now // (60 * 10**9)]:
        path = ROOT / "metrics" / f"{minute}.jsonl"
        if path.is_file():
            with path.open("rb") as f:
                for line in f:
                    stamp, method, status, duration, count = json.loads(line)
                    if now - 60 * 10**9 < stamp <= now:
                        n += 1
                        errors += int(status not in (200, 201))
                        maximum = max(duration, maximum)
                        if status == 201 and method == "PUT":
                            writes += count
    queued = size = 0
    for p in (ROOT / "trg/v1").glob("*/*/*/*/*/segments/*.gz"):
        try:
            size += p.stat().st_size
            queued += 1
        except FileNotFoundError:
            pass
    return dict(queue=queued, queued_bytes=size, blob_requests_60s=n, blob_non2xx_60s=errors,
                max_blob_latency_ns=maximum, accepted_put_bps=writes // 60)

def status():
    now = time.time_ns()
    v = usage()
    row = dict(sample_ns=now, boot=sha(Path("/proc/sys/kernel/random/boot_id").read_bytes()),
               mono=time.monotonic_ns(), **v)
    if threshold(v, 85):
        interrupt("capacity")
    old = state("watch.json")
    growth = 0
    if old.get("boot") == row["boot"] and old.get("mono", 0) < row["mono"]:
        growth = max(0, v["used"] - old["used"]) * 10**9 // (row["mono"] - old["mono"])
    row.update(growth_bps=growth, **metrics(now))
    if threshold(v, 85):
        row.update(mode="protect", hold_next=True, urgent=True, interrupt=True)
        return row
    sc, claim, pv = topology()
    mounted(claim, pv, v)
    # Expansion can be asynchronous. Keep the fence in force until the
    # original PVC UID, actual volume, grown filesystem and a write all match.
    pending = state("resize.json")
    if pending:
        check(pending["uid_hash"] == sha(claim["metadata"]["uid"].encode()) and
              pending["target"] == claim_size(claim), "resize_unconfirmed")
        mounted(claim, pv, v, previous_size=pending["before"])
    row["flush_read_ns"] = io_check()
    if pending:
        replace_state("resize.json", {})
        row["expanded_gib"] = pending["target"]
    affected, total = node_pressure()
    budget = int(os.environ.get("TRG_APPROVED_MAX_GIB", "0"))
    row.update(pressure_nodes=affected, observed_nodes=total, current_gib=claim_size(claim),
               claim=target(), pv_hash=sha(pv["spec"]["csi"]["volumeHandle"].encode()))
    choice = policy(**v, growth_bps=growth, peak_bps=int(os.environ["TRG_PEAK_BPS"]),
                    largest_bytes=int(os.environ["TRG_LARGEST_BYTES"]), pressure=affected > 0,
                    healthy=not row["blob_non2xx_60s"] and not state("stop.json"),
                    active=in_block(), budget_gib=budget, current_gib=claim_size(claim))
    row.update(choice)
    if choice["mode"] == "resize":
        with lock():
            if in_block():
                row.update(mode="defer", hold_next=True)
            else:
                ops = change_request(sc, claim, choice, budget, active=False)
                marker = dict(uid_hash=sha(claim["metadata"]["uid"].encode()), before=v["total"],
                              target=choice["target_gib"], issued=now)
                local(ROOT / "telemetry" / f"extend-{now}.json", pack(marker))
                replace_state("resize.json", marker)
                result = kube("/api/v1/namespaces/" + NS + "/persistentvolumeclaims/" + target(), ops)
                check(result["metadata"]["uid"] == claim["metadata"]["uid"]
                      and claim_size(result) == choice["target_gib"], "patch_ack")
                row["resize_requested_gib"] = choice["target_gib"]
    return row


def serve():
    environment()
    while True:
        t = time.monotonic()
        try:
            row = status()
        except Exception as e:
            row = dict(mode="hold", hold_next=True, sample_ns=time.time_ns(),
                       cause=e.code if isinstance(e, Fault) else "telemetry_unavailable")
        name = f'{row["sample_ns"]}.json'
        local(ROOT / "telemetry" / name, pack(row))
        replace_state("watch.json", row)
        print(pack(row).decode(), flush=True)
        time.sleep(max(0, PERIOD - (time.monotonic() - t)))


def ready():
    row = state("watch.json")
    check(row and row.get("boot") == sha(Path("/proc/sys/kernel/random/boot_id").read_bytes()) and
          0 <= time.monotonic_ns() - row.get("mono", 0) <= 75 * 10**9 and
          row.get("claim") == target(), "monitor_stale")
    check(not row["hold_next"] and not state("stop.json") and not state("resize.json"), "hold")
    return row


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["serve", "size", "ready"])
    parser.add_argument("--largest-bytes", type=int)
    parser.add_argument("--peak-bps", type=int)
    args = parser.parse_args()
    try:
        if args.action == "size":
            print(tier(args.largest_bytes, args.peak_bps))
        elif args.action == "ready":
            environment()
            ready()
        else:
            serve()
    except Exception as exc:
        sys.exit(exc.code if isinstance(exc, Fault) else "storage_check_failed")
