# SPDX-License-Identifier: Apache-2.0
"""ACR only. Assemble the locked P5 operator, without fetching a repository archive."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request


PARENT = "19d3b7bb60a951c29bf20e89963715da3588b602"
SOURCE = "https://raw.githubusercontent.com/ihsenalaya/trust-revocation-gap/" + PARENT + "/"
CAMPAIGN = "trg-kind-20261228t1329z-3b4e2d1"
KIND = "experiments/" + CAMPAIGN + "/"
PROTOCOL = "experiments/controle-trg-20261228t1721z-5862ed5/lecture/v2.1/" + CAMPAIGN + "/protocol.yaml"
BASE = "experiments/trg-3-1-ebpf-enforcement/lecture/controller/base.sha256"
PATCH = KIND + "diff/operator.patch"
BUILD = KIND + "inventory/build.json"
HISTORICAL = "f7fb0dba9a9672de5a0b83515c7dc38fb3736a5edf6e940c0a6a5d8ec8bac0ac"
METADATA = {
    PROTOCOL: "696b9df1f620e74dda8da46137b6fe91560e44a289f7c79dcfd9ac2586e2c69f",
    BASE: "84b7339de1ff7cc75bcd80a3488f0d001d00b510f864cfe9999b018c188f7bbc",
    PATCH: "6dc9ed9a539adfd45bc350f27a0b482d534b4aaa00d9f90063db9a296828a4b5",
    BUILD: "c33004c822be3764e7d5aec88881aa3b6f1b262a76da81b8f24533cee912c4f9",
}
# Paths in the operator module map to their historical continuation sources.
EDITS = {
    "cmd/main.go": (
        "tools/main.go", "034d10557f5a1cb58e2e6d8a789d01f65afbd1d6831d3f040a412f83326d0bd4"),
    "internal/controller/artifacttrustassessment_controller.go": (
        "tools/artifacttrustassessment_controller.go",
        "582fa0e5fa5c587fa49235941829b7728e3f28cd3f7dc049e8a3fa8df6bba48b"),
    "internal/collector/controlledevidence.go": (
        "tools/controlledevidence.go", "9a93278d354f9ed450c487ad06ecfec2c6b486e8a4259dae332d0bc0fb70e2ab"),
    "internal/trgtrace/trace.go": (
        "work/operator/internal/trgtrace/trace.go",
        "9c19009423c13bdb82e1a6d4da2b1e79525098f74f77dec0588a34ed7643a507"),
    "internal/trgtrace/trace_test.go": (
        "work/operator/internal/trgtrace/trace_test.go",
        "00c545d9d66811b265d6dee67396caba9ffbfbc447fda061f013b3b5675ee74a"),
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def require(ok, label):
    if not ok:
        raise ValueError(label)


def fetch(item):
    path, pin = item
    request = urllib.request.Request(SOURCE + path, headers={"User-Agent": "TRG-P5-ACR-source"})
    for n in range(3):
        try:
            with urllib.request.build_opener(NoRedirect()).open(request, timeout=15) as result:
                data = result.read(2**20 + 1)
            break
        except (urllib.error.URLError, TimeoutError):
            if n == 2:
                raise
            time.sleep(2**n)
    require(len(data) <= 2**20 and sha256(data).hexdigest() == pin, "source pin: " + path)
    return path, data


def write(path, data):
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("xb") as handle:
        handle.write(data)


def manifest(body, pins):
    result = {}
    for line in body.decode("ascii").splitlines():
        digest, sep, name = line.partition("  ")
        require(sep and re.fullmatch(r"[a-f0-9]{64}", digest) and name not in result and
                re.fullmatch(r"go\.(?:mod|sum)|(?:api|cmd|internal)/(?:[a-z0-9_]+/)*[a-z0-9_.]+\.go", name),
                "invalid operator manifest")
        require(pins["work/operator/" + name] == digest, "base differs from 2.1: " + name)
        result[name] = digest
    require(len(result) == 28 and set(result).intersection(EDITS) ==
            {k for k, (p, _) in EDITS.items() if p.startswith("tools/")}, "base scope")
    return result


def main():
    require(sys.argv[1:] == [PARENT], "parent mismatch")
    with ThreadPoolExecutor(max_workers=4) as worker:
        meta = dict(worker.map(fetch, METADATA.items()))
        protocol = json.loads(meta[PROTOCOL])
        require(protocol["campaign"] == CAMPAIGN and protocol["version"] == "2.1-kind" and
                protocol["stage"] == "frozen", "protocol")
        pins = protocol["inputs"]
        original = manifest(meta[BASE], pins)
        inventory = {x["file"]: x for x in json.loads(meta[BUILD])}
        require(inventory["tools/trg"]["new_sha256"] == pins["tools/trg"] == HISTORICAL,
                "operator lineage")
        for path in ("cmd/main.go", "internal/controller/artifacttrustassessment_controller.go",
                     "internal/enforcement/actions.go"):
            record = inventory["operator/" + path]
            require(record["git_base"] == record["unmodified_input"] == original[path], "git base")
        for path, digest in EDITS.values():
            if path.startswith("work/"):
                require(pins[path] == digest, "trace pin")
        tasks = [("operator/" + key, digest) for key, digest in original.items()]
        tasks.extend((KIND + "continuation/" + key, digest) for key, digest in EDITS.values())
        sources = dict(worker.map(fetch, tasks))

    # Prove equality of the three replacements and the trace package with the
    # published patch. Only an unrelated test correction is excluded. No patch
    # from the AP201, admission, multitrust or eBPF builds is consumed.
    require(not Path("operator").exists() and not Path("compare").exists(), "dirty builder")
    for path in EDITS:
        if path in original:
            write("compare/" + path, sources["operator/" + path])
    subprocess.run(["git", "apply", *("--include=" + path for path in EDITS), "-"],
                   input=meta[PATCH], cwd="compare", check=True)
    locked = dict(original)
    for path, (remote, digest) in EDITS.items():
        data = sources[KIND + "continuation/" + remote]
        require(Path("compare", path).read_bytes() == data, "patch drift: " + path)
        sources["operator/" + path] = data
        locked[path] = digest
    for path in locked:
        write("operator/" + path, sources["operator/" + path])
    inputs = "".join(f"{h}  {path}\n" for path, h in sorted(locked.items())).encode("ascii")
    write("operator-inputs.sha256", inputs)
    print("TRG_P5_INPUTS", PARENT, "protocol=2.1-kind", "patch=" + METADATA[PATCH],
          "manifest=" + sha256(inputs).hexdigest(), "operator_files=" + str(len(locked)))


if __name__ == "__main__":
    main()
