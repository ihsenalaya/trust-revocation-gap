# SPDX-License-Identifier: Apache-2.0
"""Azure assembly. Read-only download of allowlisted public source files."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import platform
import re
import sys
import time
import urllib.error
import urllib.request

PARENT = "19d3b7bb60a951c29bf20e89963715da3588b602"
SOURCE = "https://raw.githubusercontent.com/ihsenalaya/trust-revocation-gap/" + PARENT + "/"
REFERENCE = "experiments/trg-3-1-ingressnightmare-blue-green/"
BASE = Path(__file__).resolve().parent


class Strict(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def entries(text, operator=False):
    pattern = (r"(?:go\.(?:mod|sum)|(?:api|internal|config)/(?:[a-z0-9_]+/)*[a-z0-9_]+(?:\.[a-z0-9_]+)*\.(?:go|yaml))" if operator
               else r"(?:control|deploy|enforcer|traffic)/[a-z0-9_]+\.(?:go|sha256|py|c|sh|mod|sum)")
    out = {}
    for line in text.splitlines():
        h, sep, path = line.partition("  ")
        if (not sep or not re.fullmatch(pattern, path) or path in out
                or not re.fullmatch(r"[a-f0-9]{64}", h)):
            raise ValueError("invalid pinned list")
        out[path] = h
    return out


def fetch(job):
    origin, path, digest = job
    request = urllib.request.Request(SOURCE + origin, headers={"User-Agent": "TRG-BG-ACR-source"})
    for n in range(3):
        try:
            with urllib.request.build_opener(Strict()).open(request, timeout=16) as result:
                data = result.read(2**20 + 1)
            break
        except (urllib.error.URLError, TimeoutError):
            if n == 2:
                raise
            time.sleep(2**n)
    if len(data) > 2**20 or sha256(data).hexdigest() != digest:
        raise ValueError("hash mismatch: "+origin)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as out:
        out.write(data)
    return 1


def main():
    if len(sys.argv) != 3 or platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("require linux/amd64, profile and new directory")
    name, dest = sys.argv[1], Path(sys.argv[2])
    profiles = {"control": ("control/", "deploy/"), "bench": ("traffic/",), "agent": ("enforcer/",)}
    selected = entries((BASE/"inputs.sha256").read_text(encoding="ascii"))
    jobs = [(REFERENCE + f, dest/f, h) for f, h in selected.items() if f.startswith(profiles[name])]
    if len(jobs) != {"control": 11, "agent": 16, "bench": 2}[name]:
        raise ValueError("missing sources")
    dest.mkdir(mode=0o755)
    with ThreadPoolExecutor(max_workers=4) as pool:
        count = sum(pool.map(fetch, jobs))
        if name == "control":
            op = entries((dest/"control"/"base.sha256").read_text(encoding="ascii"), operator=True)
            if len(op) != 9:
                raise ValueError("operator files")
            count += sum(pool.map(fetch, [("operator/"+k, dest/"operator"/k, h) for k, h in op.items()]))
    print("TRG_BG parent=%s profile=%s inputs=%d" % (PARENT, name, count))


if __name__ == "__main__":
    main()
