# SPDX-License-Identifier: Apache-2.0
"""Fetch only the locked, non-data inputs. Never request a repository archive."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request


PARENT = "19d3b7bb60a951c29bf20e89963715da3588b602"
SOURCE = "https://raw.githubusercontent.com/ihsenalaya/trust-revocation-gap/" + PARENT + "/"
REFERENCE = "experiments/trg-3-1-ebpf-enforcement/lecture/"
REFERENCE_PINS = "controller/base.sha256"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def manifest(body, operator=False):
    items = {}
    pattern = (r"(?:go\.(?:mod|sum)|(?:api|internal|cmd)/(?:[a-z0-9_]+/)*[a-z0-9_]+(?:\.[a-z0-9_]+)*\.go)" if operator else
               r"(?:controller|admission|deploy)/[a-z0-9_]+\.(?:go|sha256|patch|py)")
    for line in body.splitlines():
        h, sep, path = line.partition("  ")
        if (not sep or not re.fullmatch(pattern, path) or path in items or
                not re.fullmatch(r"[a-f0-9]{64}", h)):
            raise ValueError("invalid pinned input list")
        items[path] = h
    if not items:
        raise ValueError("empty input list")
    return items


def fetch(item):
    path, digest = item
    request = urllib.request.Request(SOURCE + path, headers={"User-Agent": "TRG-3.1-ACR-source"})
    for n in range(3):
        try:
            with urllib.request.build_opener(NoRedirect()).open(request, timeout=15) as result:
                data = result.read(2**20 + 1)
            break
        except (urllib.error.URLError, TimeoutError):
            if n == 2:
                raise
            time.sleep(2**n)
    if len(data) > 2**20 or sha256(data).hexdigest() != digest:
        raise ValueError("source hash mismatch " + path)
    name = Path(path)
    name.parent.mkdir(parents=True, exist_ok=True)
    with name.open("xb") as out:
        out.write(data)
    return path


def main():
    if len(sys.argv) != 2 or sys.argv[1] != PARENT:
        raise ValueError("parent mismatch")
    script = Path(__file__).with_name("build.sh").read_text(encoding="ascii")
    block = script.split("<<'PIN'\n", 1)[1].split("\nPIN\n", 1)[0]
    base = manifest(block)
    fetch((REFERENCE + REFERENCE_PINS, base.pop(REFERENCE_PINS)))
    op = manifest(Path(REFERENCE + REFERENCE_PINS).read_text(encoding="ascii"), operator=True)
    tasks = [(REFERENCE + k, h) for k, h in base.items()]
    tasks.extend(("operator/" + k, h) for k, h in op.items())
    with ThreadPoolExecutor(max_workers=4) as worker:
        count = len(list(worker.map(fetch, tasks)))
    print("TRG_SOURCE parent=%s sha256_verified=%d" % (PARENT, count + 1))


if __name__ == "__main__":
    main()
