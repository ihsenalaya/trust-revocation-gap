"""Resolve two approved Docker Official Python image roots, metadata only, never layers."""
import base64
import hashlib
import json
from pathlib import Path
import urllib.request

from src.p2 import verify_image, require

REG = "https://registry-1.docker.io/v2/library/python/"
REPO = "docker.io/library/python@"
LOCK = Path(__file__).resolve().parents[1] / "manifests/p2-images.json"
ROOTS = {
    "target": ("3.12.16-slim", "sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"),
    "other": ("3.12.16-slim-bookworm", "sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2"),
}
def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def leaf(index):
    [platform] = [x for x in json.loads(index)["manifests"] if
                  x.get("platform") == {"architecture": "amd64", "os": "linux"}]
    return platform["digest"]


def verified(doc, role, image_id=None):
    item = doc["target" if role == "target" else "other"]
    tag, top = ROOTS["target" if role == "target" else "other"]
    index, manifest, config = (base64.b64decode(item[k], validate=True)
                               for k in ("index", "manifest", "config"))
    ref = REPO + leaf(index)
    require(item["tag"] == tag and item["ref"] == ref, "wrong OCI lock")
    verify_image(REPO + top, image_id or ref, manifest, index=index)
    check = verify_image(ref, image_id or ref, manifest)
    body = json.loads(manifest)
    cfg = json.loads(config)
    require(sha(config) == check["config_digest"] and body["config"]["size"] == len(config)
            and cfg["os"] == "linux" and cfg["architecture"] == "amd64"
            and len(cfg["rootfs"]["diff_ids"]) == len(body["layers"])
            and "PYTHON_VERSION=3.12.16" in cfg["config"]["Env"], "incorrect Python platform/config")
    return dict(check, index_digest=top, layer_bytes=sum(i["size"] for i in body["layers"]))


class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(newurl.startswith("https://"), "reject non-TLS redirect")
        target = super().redirect_request(req, fp, code, msg, headers, newurl)
        if target:
            target.remove_header("Authorization")
        return target


def fetch():
    opener = urllib.request.build_opener(Redirect())
    url = "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:pull"
    with opener.open(url, timeout=15) as auth:
        token = json.load(auth)["token"]

    def get(api, digest):
        req = urllib.request.Request(REG + api + "/" + digest,
            headers={"Accept": "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/octet-stream"})
        req.add_unredirected_header("Authorization", "Bearer " + token)
        with opener.open(req, timeout=15) as response:
            data = response.read(1024 * 1024)
        require(len(data) < 1024 * 1024 and sha(data) == digest, "artifact digest or size")
        return data

    doc = {}
    for key, (tag, top) in ROOTS.items():
        index = get("manifests", top)
        manifest = get("manifests", leaf(index))
        config = get("blobs", json.loads(manifest)["config"]["digest"])
        doc[key] = {k:base64.b64encode(v).decode("ascii") for k,v in
                    dict(index=index, manifest=manifest, config=config).items()}
        doc[key].update(tag=tag, ref=REPO + leaf(index))
        verified(doc, key)
    require(doc["target"]["ref"] != doc["other"]["ref"], "same image")
    return doc


if __name__ == "__main__":
    try:
        doc = json.loads(LOCK.read_bytes()) if LOCK.exists() else fetch()
        for role in ROOTS:
            print(role, verified(doc, role))
        if not LOCK.exists():
            with LOCK.open("x") as f:
                json.dump(doc, f, sort_keys=True, indent=2)
                f.write("\n")
    except Exception as exc:
        raise SystemExit(f"metadata error {type(exc).__name__} {getattr(exc, 'code', '')}") from None
