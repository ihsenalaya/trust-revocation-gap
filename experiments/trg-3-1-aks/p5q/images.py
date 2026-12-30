# SPDX-License-Identifier: Apache-2.0
"""Azure only, P5 pilot workload bytes. No registry writes or workload execution.

build DIR [--source OCI_ROOT] reconstructs the first twelve historical
variants. An optional source is a verified local OCI blob store in Azure
containing the four original, digest-named blobs. verify DIR checks the
standalone package without contacting any registry or relying on a tag.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import ssl
import sys
import urllib.parse

COMMIT = "76c01618f5ec49505b9accba4ce3d8e60745bc19"
HISTORY = "trg-20261227t2140z-796b068"
INVENTORY = "experiments/" + HISTORY + "/inventory/images.json"
GIT_BLOB = "d5d7e16746bd6ec73d387776f35351ca16846427"
INDEX = "sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
MANIFEST = "sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f"
CONFIG = "sha256:b116e155074440ffd9e449559433feb4cd2341eb3554b1da1c638c976e56451d"
LAYER = "sha256:034d6572bf287fa79604fee9be062f0683809ae3a3685bc7b0e17bd1c48c50e8"
DIFF_ID = "sha256:97e4ece8f8a4d01b66df2c55c1f1e8a2860597b54dffbbc0df2f9942062cb34d"
LAYER_SIZE = 2206402
PLATFORM = {"architecture": "amd64", "os": "linux"}
MEDIA = "application/vnd.oci.image."
SLOTS = tuple(f"{level}-{n}" for level in ("high", "medium", "low") for n in range(1, 5))
# Exact ordered (manifest, config) pairs in inventory/images.json. No repository
# or mutable tag is used to establish identity. The historic labels are bytes
# of these images and confer no AKS authorization or campaign identity.
PAIRS = (
    ("8c07cbfaf0baa3598dd780f788ce88caf74cc26e4d8cf9c0ab73a2fbc337c620",
     "324712fb61971664d40e7e2d97626d920d02cbc6516f27e753aea4b8dc5023da"),
    ("1e049dc9ffca402bf5f6ba442d172401b6c28e1c5c587e1c46b883e9f4549957",
     "3b35a5e0a2ffbdbf1895acff440b38852db20d4fe5fe7b114a460f893d42e256"),
    ("2486d91f219e24c6219ebcdf6e90b23ae5fda376396a71a7d1aac7b2d50b2a78",
     "3454834e828f9c4bf3dd8169b1604d57c98f052d2e1050958e3d18c57b9625e0"),
    ("bc6a8e19ae79b9db0ccc2b914f583707b3c6600e7c3f6b38030910cedc4cdd74",
     "60c1de399845b427005609163632fae0e641cae9f1786f38b459df241e3af2cb"),
    ("1d8cf55544940c3a6c675a8eef5eab2801f2faae3336d0838526900bc816fd68",
     "8672965f0e7f8590a96c368bfd1d6f5f3072ba4686675aadfe1e50325e399f90"),
    ("3e68edf5f15ac36da1731bab4ffd4d608347db1119020a6d5303b9572a0c3639",
     "b03183211eb2c0e644b799b12199955fbdf6c0aa51c43993cb57adf30cae7aa8"),
    ("c9319dad37142ac497418d2bcb35e57e9fa2e2bd0d2da32044a1ba8c6e0e539d",
     "c3851cb06384a9810ae14bd22b770563aea3912cda7a15570e31526f780995c3"),
    ("6c677785178b2bea72e35c29773187a143513b405e7b2bfb674610b1bcb33314",
     "fde70e4fda426b45839467cf0daa213999e6c4eacef7d0b8e8f153613e3684ba"),
    ("95dade1ac83fe50a9267c62c8fe3c4f7a2d7fe34058651503a8c11f6a58690c4",
     "1ce18a55c45ac0c4ff13aa126ed3643ea32e4a0b624e17aef74a2f976439e0e3"),
    ("dde7c683fb54b389b912cd0932e3499ae1c9c375d0f1d24cd2fefe490d2b8417",
     "0c59b7ead7bb56a3ae44ed0a4ae0e5c5adcaed5a5d1a10cd1a4bc3f730f1db61"),
    ("4e142b9ba0666894b5e26f94ed89897120beb18bb55de76e8bb651b9620db5be",
     "941309ab558afd4862130009952c2a57ac0514f44ffeabca93ad52185f172b25"),
    ("34ede9d1523ba84b48239074d0bba742b24f391d1dcfe7c702482cf8c3593d8e",
     "af53d95b8081433025b14039c6f304b1c440c415e42c6716f35f5c6949cc1970"),
)

class Refusal(Exception):
    """Only fixed diagnostic codes are allowed on stdout."""


def need(test, code):
    if not test:
        raise Refusal(code)


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def packed(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def unique(items):
    values = dict(items)
    need(len(values) == len(items), "duplicate_key")
    return values


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def key(digest):
    need(re.fullmatch("sha256:[0-9a-f]{64}", digest), "digest_format")
    return "blobs/sha256/" + digest[7:]


def variants():
    need(len(set(h for h, _ in PAIRS)) == len(set(c for _, c in PAIRS)) == len(PAIRS) == 12,
         "source_population")
    for n, (slot, (h, c)) in enumerate(zip(SLOTS, PAIRS, strict=True), 1):
        yield dict(slot=slot, tag=f"trg796b068-{n:03d}", manifest="sha256:" + h, config="sha256:" + c)


def get(host, path, headers, cap, code, *, redirect=False):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(host, timeout=30, context=ctx)
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        if redirect and resp.status in (302, 307):
            loc = urllib.parse.urlsplit(resp.getheader("Location", ""))
            allowed = (loc.hostname in ("production.cloudflare.docker.com", "production.cloudfront.docker.com")
                       or re.fullmatch(r"docker-images-prod\.[a-z0-9]{32}\.r2\.cloudflarestorage\.com",
                                       loc.hostname or ""))
            need(allowed and loc.scheme == "https" and loc.port in (None, 443) and
                 not loc.username and not loc.password and not loc.fragment and loc.path.startswith("/"),
                 code + "_redirect")
            # Signed CDN URLs and ephemeral anonymous pull tokens stay in memory.
            return get(loc.hostname, loc.path + ("?" + loc.query if loc.query else ""), {}, cap, code)
        need(resp.status == 200, code + "_http_" + str(resp.status))
        raw = resp.read(cap + 1)
        need(0 < len(raw) <= cap, code + "_length")
        return raw
    except (OSError, http.client.HTTPException) as exc:
        raise Refusal(code + "_" + type(exc).__name__) from None
    finally:
        conn.close()


def source_reader(local):
    if local is not None:
        return lambda digest, cap, code: read(local, key(digest), cap)
    # No login, registry configuration, managed identity or secret supplied by the caller.
    url = "/token?service=registry.docker.io&scope=repository:library/busybox:pull"
    token = parse(get("auth.docker.io", url, {}, 65536, "auth"))["token"]
    need(isinstance(token, str) and re.fullmatch(r"[a-zA-Z0-9_.=-]{1,32768}", token), "anonymous_auth")
    def fetch(digest, cap, code):
        blob = digest in (CONFIG, LAYER)
        path = "/v2/library/busybox/" + ("blobs/" if blob else "manifests/") + digest
        headers = {"Authorization": "Bearer " + token}
        if not blob:
            headers["Accept"] = MEDIA + ("index.v1+json" if digest == INDEX else "manifest.v1+json")
        return get("registry-1.docker.io", path, headers, cap, code, redirect=blob)
    return fetch


def check_layer(raw):
    need(len(raw) == LAYER_SIZE and sha(raw) == LAYER, "layer_digest")
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        expanded = stream.read((16 << 20) + 1)
    need(len(expanded) <= 16 << 20 and sha(expanded) == DIFF_ID, "diff_id")


def get_source(local):
    fetch = source_reader(local)
    def take(digest, cap, code):
        raw = fetch(digest, cap, code)
        need(sha(raw) == digest, code + "_digest")
        return raw
    index = parse(take(INDEX, 1 << 20, "index"))
    need(index["schemaVersion"] == 2 and index["mediaType"] == MEDIA + "index.v1+json", "index_format")
    amd = [entry for entry in index["manifests"] if entry.get("platform") == PLATFORM]
    need(len(amd) == 1 and amd[0]["digest"] == MANIFEST and
         amd[0]["mediaType"] == MEDIA + "manifest.v1+json", "platform")
    manifest = take(MANIFEST, 1 << 20, "manifest")
    need(len(manifest) == amd[0]["size"], "manifest_length")
    m = parse(manifest)
    config, layer = take(CONFIG, 1 << 20, "config"), take(LAYER, LAYER_SIZE, "layer")
    need(m["schemaVersion"] == 2 and m["mediaType"] == MEDIA + "manifest.v1+json", "manifest_format")
    for desc, blob, kind in ((m["config"], config, "config.v1+json"),
                             (m["layers"][0], layer, "layer.v1.tar+gzip")):
        need(desc["digest"] == sha(blob) and desc["size"] == len(blob) and
             desc["mediaType"] == MEDIA + kind, "source_descriptor")
    need(len(m["layers"]) == 1, "source_layers")
    check_layer(layer)
    cfg = parse(config)
    need(all(cfg[k] == v for k, v in PLATFORM.items()) and
         cfg["rootfs"] == {"type": "layers", "diff_ids": [DIFF_ID]}, "config_platform")
    return m, cfg, layer


def index_bytes(rows, blobs):
    descriptors = [dict(mediaType=MEDIA + "manifest.v1+json", platform=PLATFORM,
                        annotations={"org.opencontainers.image.ref.name": r["tag"]},
                        digest=r["manifest"], size=len(blobs[r["manifest"]])) for r in rows]
    return packed(dict(schemaVersion=2, mediaType=MEDIA + "index.v1+json", manifests=descriptors))


def package(blobs):
    rows = list(variants())
    index = index_bytes(rows, blobs)
    report = dict(schema="trg.p5.workloads/1", scope="oci-only", variants=rows,
                  historical_commit=COMMIT, historical_source=INVENTORY, historical_blob=GIT_BLOB,
                  platform=PLATFORM, source_index=INDEX, source_manifest=MANIFEST, source_config=CONFIG,
                  layer=LAYER, layer_bytes=LAYER_SIZE, diff_id=DIFF_ID, index_sha256=sha(index),
                  blob_count=len(blobs), signatures="NOT_CHECKED", runtime="NOT_CHECKED")
    files = {"oci/" + key(digest): raw for digest, raw in blobs.items()}
    files["oci/oci-layout"] = packed({"imageLayoutVersion": "1.0.0"})
    files["oci/index.json"] = index
    files["receipt.json"] = packed(report) + b"\n"
    return files


def build(dest, local):
    need(not dest.exists() and not dest.is_symlink(), "new_destination")
    m, config, layer = get_source(local)
    blobs = {LAYER: layer}
    for ref in variants():
        cfg, manifest = copy.deepcopy(config), copy.deepcopy(m)
        labels = cfg["config"].get("Labels") or {}
        labels.update({"trg.campaign/id": HISTORY, "trg.campaign/variant": ref["tag"]})
        cfg["config"]["Labels"] = labels
        content = packed(cfg)
        need(sha(content) == ref["config"], "variant_config_" + ref["slot"])
        manifest["config"].update(size=len(content), digest=ref["config"])
        document = packed(manifest)
        need(sha(document) == ref["manifest"], "variant_manifest_" + ref["slot"])
        blobs.update({ref["config"]: content, ref["manifest"]: document})
    files = package(blobs)
    dest.mkdir()
    (dest / "oci/blobs/sha256").mkdir(parents=True)
    for name, data in files.items():
        with (dest / name).open("xb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())


def read(root, rel, cap):
    path = root / rel
    need(path.absolute() == path.resolve(strict=True) and path.is_file() and
         path.stat().st_nlink == 1 and 0 < path.stat().st_size <= cap, "unexpected_source")
    with path.open("rb") as file:
        data = file.read(cap + 1)
    need(0 < len(data) <= cap, "length")
    return data


def verify(dest):
    need(dest.absolute() == dest.resolve(strict=True) and dest.is_dir(), "layout_root")
    blobs = {}
    def load(digest):
        data = read(dest, "oci/" + key(digest), LAYER_SIZE if digest == LAYER else 1 << 20)
        need(sha(data) == digest, "readback_hash")
        blobs[digest] = data
        return data
    check_layer(load(LAYER))
    for ref in variants():
        doc, raw = parse(load(ref["manifest"])), load(ref["config"])
        cfg = parse(raw)
        labels = cfg["config"]["Labels"]
        need(labels["trg.campaign/id"] == HISTORY and labels["trg.campaign/variant"] == ref["tag"]
             and cfg["rootfs"]["diff_ids"] == [DIFF_ID] and all(cfg[k] == v for k, v in PLATFORM.items()),
             "readback_config")
        need(doc["schemaVersion"] == 2 and doc["mediaType"] == MEDIA + "manifest.v1+json"
             and doc["config"]["digest"] == ref["config"] and doc["config"]["size"] == len(raw)
             and doc["config"]["mediaType"] == MEDIA + "config.v1+json" and len(doc["layers"]) == 1
             and doc["layers"][0]["digest"] == LAYER and doc["layers"][0]["size"] == LAYER_SIZE
             and doc["layers"][0]["mediaType"] == MEDIA + "layer.v1.tar+gzip", "readback_manifest")
    need(len(blobs) == 25, "blob_population")
    expected = package(blobs)
    paths = {p.relative_to(dest).as_posix() for p in dest.rglob("*")}
    need(paths == set(expected) | {"oci", "oci/blobs", "oci/blobs/sha256"}, "layout_population")
    for rel in ("oci/index.json", "oci/oci-layout", "receipt.json"):
        need(read(dest, rel, 1 << 20) == expected[rel], "readback_" + rel)
    return dict(variants=12, configs=12, layers=1, index_sha256=sha(expected["oci/index.json"]),
                receipt_sha256=sha(expected["receipt.json"]), scope="oci-only")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["build", "verify"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--source", type=Path, help="Prepositioned original OCI store, Azure only")
    args = parser.parse_args()
    try:
        if args.command == "build":
            need(os.environ.get("TRG_P5_OCI_AZURE") == "1", "azure_build_only")
            build(args.directory, args.source)
        else:
            need(args.source is None, "verify_without_source")
        print("P5_OCI_OK", packed(verify(args.directory)).decode(), flush=True)
        return 0
    except Exception as exc:
        # Never pass through a token, signed URL, payload, OS error or private path.
        print("P5_OCI_REFUSED", str(exc) if isinstance(exc, Refusal) else type(exc).__name__, flush=True)
        return 3


if __name__ == "__main__":
    sys.exit(main())
