"""Enregistrement UTC/monotone d'un travail de qualification Azure, hors AKS."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

STEP = 250000000
LIMIT = 5000000


def verify(record):
    if (record["schema"] != "trg.aks.initial-clock/1" or record["source"] != "CLOCK_REALTIME"
            or record["bracket"] != "CLOCK_MONOTONIC" or not re.fullmatch("aci-trg31-[a-z0-9-]+",record["job"])
            or not re.fullmatch("[0-9a-f]{64}",record["boot_sha256"])):
        raise ValueError("source")
    times = record["samples"]
    if len(times) != 481:
        raise ValueError("count")
    low, high, previous, prior = [], [], None, -1
    for i, sample in enumerate(times):
        index, before, utc, after = sample
        if not (all(type(v) is int for v in sample) and index == i and prior <= before <= after
                and before > 0 and utc > 0):
            raise ValueError("order")
        if previous is not None and (abs(before-previous-STEP) > 50000000
                                     or abs(before-times[0][1]-STEP*i) > 50000000):
            raise ValueError("cadence")
        low.append(utc-after)
        high.append(utc-before)
        previous, prior = before, after
    span = max(high)-min(low)
    duration = times[-1][1]-times[0][3]
    if not (duration >= 120000000000 and span <= LIMIT):
        raise ValueError("clock")
    return dict(n=len(times), span_ns=span, duration_ns=duration)


def main():
    if not (len(sys.argv)==3 and os.environ.get("TRG_ADMIT_IN_AZURE") == "1"
            and os.name == "posix" and re.fullmatch("aci-trg31-[a-z0-9-]+",sys.argv[1])):
        raise ValueError("scope")
    boot = Path("/proc/sys/kernel/random/boot_id").read_bytes()
    data = dict(schema="trg.aks.initial-clock/1",job=sys.argv[1],source="CLOCK_REALTIME",
                bracket="CLOCK_MONOTONIC",boot_sha256=hashlib.sha256(boot).hexdigest(),samples=[])
    os.umask(0o077)
    with Path(sys.argv[2]).open("xb") as file:
        try:
            for index in range(481):
                if index:
                    deadline = data["samples"][0][3]+index*STEP
                    while (remaining := deadline-time.monotonic_ns()) > 0:
                        time.sleep(remaining/1000000000)
                data["samples"].append([index, time.monotonic_ns(),
                                        time.clock_gettime_ns(time.CLOCK_REALTIME), time.monotonic_ns()])
        finally:
            raw = json.dumps(data,sort_keys=True,separators=(",",":")).encode()
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
            print("CLOCK_RECEIPT", hashlib.sha256(raw).hexdigest(), flush=True)
    stats = verify(data)
    print("CLOCK_OK",stats["n"],stats["span_ns"],stats["duration_ns"])


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("CLOCK_REFUS")
