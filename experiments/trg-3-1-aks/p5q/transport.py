# SPDX-License-Identifier: Apache-2.0
"""Single-registry ACR quick task. Never call this program from a workload.

The default mode is refusal. 'check' verifies dd1k locally and reads the private
source by digest using ORAS's default authentication. 'publish' repeats that gate,
then uploads the layer, configs and manifests using digest references only.
'verify' performs the same remote readback without issuing any push. The ACR
registry hostname is locked at build time to the campaign's source configuration.
No credentials are supplied, extracted or logged. A task may fail part way
through: only P5_TRANSPORT_OK in publish or verify proves a complete readback.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

APP = Path("/opt/p5")
PAYLOAD = Path("/release")
ORAS = "/usr/local/bin/oras"
BUNDLE = "sha256:ac0c7f3c9f7943650670a81ac0a8b5a3d87c3d8c7a5e71c58a3a5e08d59afbab"
RECEIPT = "sha256:65a16f49f60735302d70b37f80020877946308a7ebf062df7073599c9a38655c"
INDEX = "sha256:dd1e205113b03d241cd6d9a09d611d182c472b02200196c1816b72f242260fd0"
INPUT = "9c7e68585b0a2ffacf63141a7d12c406b21f8555"
MEDIA = "application/vnd.oci.image."
READBACK = {"scope": "oci-only", "variants": 12, "configs": 12, "layers": 1,
            "receipt_sha256": RECEIPT, "index_sha256": INDEX}


class Refused(Exception):
    """Fixed diagnostic codes only."""


def need(test, code):
    if not test:
        raise Refused(code)


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def emit(kind, **fields):
    print("P5_TRANSPORT_" + kind, json.dumps(fields, sort_keys=True, separators=(",", ":")),
          flush=True)


def pin_source():
    # Build stage only. Match a single literal assignment; never evaluate PowerShell.
    base = Path("/tool")
    need(Path(__file__).resolve().parent == base, "stage")
    script = (base / "control.ps1").read_text(encoding="utf-8-sig")
    names = re.findall(r"(?m)^\$acr='([a-z0-9]{5,50})'[ \t]*$", script)
    host = os.environ.get("REGISTRY", "")
    need(len(names) == 1 and host == names[0] + ".azurecr.io", "registry_source")
    with (base / "host.sha256").open("x", encoding="ascii") as f:
        f.write(sha(host.encode("ascii")))


def validate_local(images):
    # The helper and the transport envelope must agree with the recorded ACR run.
    source = images.parse((APP / "receipts.json").read_bytes())
    proof = source["payload"]
    need(source["input"] == INPUT and proof["run"] == "dd1k" and
         proof["repository"] == ["trg/p5-images"] and proof["digest"] == [BUNDLE] and
         proof["status"] == "Succeeded", "source_receipt")
    lines = proof["lines"]
    need(len(lines) == 2 and all(line.startswith("P5_OCI_OK ") and
         images.parse(line[len("P5_OCI_OK "):]) == READBACK for line in lines), "source_checks")
    need(images.verify(PAYLOAD) == READBACK, "local_replay")
    receipt = images.parse((PAYLOAD / "receipt.json").read_bytes())
    rows = list(images.variants())
    need(receipt["variants"] == rows and receipt["layer"] == images.LAYER and
         len(rows) == 12 and len({r["manifest"] for r in rows}) == 12 and
         len({r["config"] for r in rows}) == 12, "mapping")
    return rows


class Transfer:
    def __init__(self):
        self.mode = "unset"
        self.operation = "context"
        self.attempted = 0
        self.verified_blobs = 0
        self.verified_slots = 0
        self.deadline = time.monotonic() + 540

    def context(self):
        need(Path(__file__).resolve().parent == APP and len(sys.argv) == 1, "task_context")
        mode = os.environ.get("P5_MODE", "")
        need(mode in ("check", "publish", "verify"), "mode")
        self.mode = mode
        host = os.environ.get("P5_REGISTRY", "")
        need(re.fullmatch(r"[a-z0-9]{5,50}\.azurecr\.io", host) and
             sha(host.encode("ascii")) == (APP / "host.sha256").read_text(encoding="ascii"),
             "wrong_registry")
        need(re.fullmatch("[a-z0-9]{1,48}", os.environ.get("P5_RUN", "")), "run_id")
        self.source = host + "/trg/p5-images@" + BUNDLE
        self.destination = host + "/trg/p5@"
        # ORAS consumes the standard client context. No login, token API, secret
        # options, manual file lookup or fallback to another credential source.
        self.env = {k: os.environ[k] for k in ("HOME", "DOCKER_CONFIG", "XDG_CONFIG_HOME")
                    if k in os.environ}
        self.env.update(PATH="/usr/local/bin:/usr/bin:/bin", SSL_CERT_FILE="/etc/debian-bundle.crt")

    def oras(self, *args, descriptor=False):
        remaining = self.deadline - time.monotonic()
        need(remaining > 2, "deadline")
        result = subprocess.run([ORAS, *args], shell=False, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE if descriptor else subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, env=self.env, cwd=APP,
                                timeout=min(remaining, 45), check=False)
        need(result.returncode == 0, "client_refused")
        if descriptor:
            need(0 < len(result.stdout) <= 65536, "descriptor_length")
            return self.images.parse(result.stdout)

    def fetch(self, kind, ref, digest, cap):
        # Raw bytes go to a private, fresh temporary file, never to the task log.
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="oci-") as work:
            path = Path(work) / "raw"
            self.oras(kind, "fetch", "--output", str(path), ref)
            data = self.images.read(Path(work), "raw", cap)
        need(sha(data) == digest, "remote_digest")
        return data

    def check_source(self):
        self.operation = "read_private_descriptor"
        desc = self.oras("manifest", "fetch", "--descriptor", self.source, descriptor=True)
        need(desc["digest"] == BUNDLE and type(desc["size"]) is int and
             0 < desc["size"] <= 1 << 20, "private_descriptor")
        self.operation = "read_private_manifest"
        raw = self.fetch("manifest", self.source, BUNDLE, desc["size"])
        need(len(raw) == desc["size"] and self.images.parse(raw)["schemaVersion"] == 2,
             "private_manifest")
        emit("SOURCE_OK", bundle=BUNDLE, receipt_sha256=RECEIPT, index_sha256=INDEX,
             mode=self.mode, oras_sha256=sha(Path(ORAS).read_bytes()))

    def transfer(self, kind, digest, media):
        self.operation = "local_" + kind
        rel = self.images.key(digest)
        root = PAYLOAD / "oci"
        cap = self.images.LAYER_SIZE if digest == self.images.LAYER else 1 << 20
        raw = self.images.read(root, rel, cap)
        need(sha(raw) == digest, "local_digest")
        ref = self.destination + digest
        if self.mode == "publish":
            self.operation = "push_" + kind
            self.attempted += 1
            desc = self.oras(kind, "push", "--descriptor", "--media-type", media,
                             ref, str(root / rel), descriptor=True)
            need(desc["digest"] == digest and desc["size"] == len(raw) and
                 desc["mediaType"] == media, "push_descriptor")
        self.operation = "readback_" + kind
        need(self.fetch(kind, ref, digest, len(raw)) == raw, "remote_bytes")
        if kind == "blob":
            self.verified_blobs += 1

    def run(self):
        self.context()
        self.operation = "validate_archive"
        sys.path.insert(0, str(APP))
        import images
        self.images = images
        rows = validate_local(images)
        self.check_source()
        if self.mode == "check":
            emit("OK", mode="check", verified_private_source=True, writes=0,
                 destination_verified=False)
            return
        self.transfer("blob", images.LAYER, MEDIA + "layer.v1.tar+gzip")
        for row in rows:
            self.transfer("blob", row["config"], MEDIA + "config.v1+json")
            self.transfer("manifest", row["manifest"], MEDIA + "manifest.v1+json")
            self.verified_slots += 1
            emit("SLOT", slot=row["slot"], manifest=row["manifest"], config=row["config"],
                 mode=self.mode, ordinal=self.verified_slots)
        self.operation = "final_check"
        need(self.verified_slots == 12 and self.verified_blobs == 13 and
             self.attempted == (25 if self.mode == "publish" else 0) and
             validate_local(images) == rows, "incomplete")
        emit("OK", mode=self.mode, destination="trg/p5", layer=images.LAYER,
             verified_blobs=self.verified_blobs, verified_manifests=self.verified_slots,
             push_commands=self.attempted, receipt_sha256=RECEIPT, destination_verified=True,
             signatures="NOT_CHECKED", runtime="NOT_CHECKED")


def main():
    job = Transfer()
    try:
        if sys.argv[1:] == ["pin-source"]:
            pin_source()
        else:
            job.run()
        return 0
    except Exception as exc:
        # CLI failures can contain endpoints and temporary authentication material.
        # Only application-owned error codes and bounded progress are observable.
        code = str(exc) if isinstance(exc, Refused) else (
            "timeout" if isinstance(exc, subprocess.TimeoutExpired) else "verification_error")
        emit("REFUSED", reason=code, operation=job.operation, mode=job.mode,
             push_commands=job.attempted, verified_blobs=job.verified_blobs,
             verified_manifests=job.verified_slots, destination_verified=False)
        return 3


if __name__ == "__main__":
    sys.exit(main())
