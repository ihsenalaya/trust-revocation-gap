"""Build digest-distinct BusyBox images locally. No registry access or pushes."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess as sp
import tarfile

BASE = Path(__file__).resolve().parents[1]
NAME = "trg-796b068"
SOURCE = "busybox:qcpu-1da5ef6"
PIN = "sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
WORKERS = (NAME+"-worker", NAME+"-worker2")
REPO = "trg.invalid/trg"


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def guard():
    for path in ("/mnt/c", BASE):
        check(shutil.disk_usage(path).free >= 1200 * 1024**2, "disk below 1200 MiB")


def command(*args, data=None, timeout=60):
    guard()
    return sp.run(args, input=data, capture_output=True, timeout=timeout, check=True).stdout


def identity(name):
    check(name in WORKERS, "target outside dedicated workers")
    cluster = json.loads((BASE / "inventory/cluster-id.json").read_text())
    info = json.loads(command("docker", "inspect", name))[0]
    labels = info["Config"]["Labels"]
    check(info["Id"] == cluster[name] and info["State"]["Running"] and
          labels.get("io.x-k8s.kind.cluster") == NAME and
          labels.get("io.x-k8s.kind.role") == "worker", "worker identity mismatch")
    return info["Id"]


def checksum(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def read_source():
    image = json.loads(command("docker", "image", "inspect", SOURCE))[0]
    check(any(d.split("@")[-1] == PIN for d in image["RepoDigests"]) and
          image["Architecture"] == "amd64" and image["Os"] == "linux", "bad source")
    blob = command("docker", "save", SOURCE)
    out = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as archive:
        for member in archive:
            if member.isfile():
                name = member.name.removeprefix("./")
                out[name] = archive.extractfile(member).read()
    return out


def packed(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def key(digest):
    return "blobs/" + digest.replace(":", "/")


def generate(files):
    def verified(ref):
        blob = files[key(ref["digest"])]
        check(checksum(blob) == ref["digest"] and len(blob) == ref["size"], "bad blob")
        return blob
    raw = files[key(PIN)]
    check(checksum(raw) == PIN, "source index checksum")
    [base] = [d for d in json.loads(raw)["manifests"] if
              d["platform"]["os"] == "linux" and d["platform"]["architecture"] == "amd64"]
    source = verified(base)
    m = json.loads(source)
    cfg = verified(m["config"])
    check(json.loads(cfg)["architecture"] == "amd64", "wrong platform")
    layers = {key(d["digest"]): verified(d) for d in m["layers"]}
    artifacts = dict(layers)
    idx = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
           "manifests": []}
    refs = {}
    for i in range(1, 81):
        tag="trg796b068-%03d"%i
        image = json.loads(cfg)
        labels = image["config"].get("Labels") or {}
        labels.update({"trg.campaign/id": BASE.name, "trg.campaign/variant": tag})
        image["config"]["Labels"] = labels
        config_blob = packed(image)
        config_id = checksum(config_blob)
        artifacts[key(config_id)] = config_blob
        manifest = json.loads(source)
        manifest["config"].update(digest=config_id, size=len(config_blob))
        data = packed(manifest)
        dg = checksum(data)
        artifacts[key(dg)] = data
        idx["manifests"].append(dict(mediaType=base["mediaType"], digest=dg, size=len(data),
            platform=base["platform"], annotations={"org.opencontainers.image.ref.name":tag}))
        refs[REPO+"@"+dg] = [dg, config_id]
    check(len(refs) == 80 and len({x[1] for x in refs.values()}) == 80, "duplicate IDs")
    artifacts["oci-layout"] = packed({"imageLayoutVersion":"1.0.0"})
    artifacts["index.json"] = packed(idx)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        for name, blob in sorted(artifacts.items()):
            info = tarfile.TarInfo(name)
            info.size = len(blob)
            archive.addfile(info, io.BytesIO(blob))
    data = buf.getvalue()
    return data, refs, dict(source_index=PIN, source_manifest=base["digest"],
                           source_config=checksum(cfg), layers=list(layers), archive=checksum(data),
                           architecture=base["platform"], variants=len(refs), repository=REPO)


def save(rel, data):
    guard()
    path = BASE / rel
    check(path.resolve() == path, "linked target")
    if path.exists():
        check(path.read_bytes() == data, "conflicting file")
    else:
        with path.open("xb") as f:
            f.write(data)


def records(node):
    raw = command("docker", "exec", identity(node), "ctr", "-n", "k8s.io", "images", "ls")
    return {p[0]:p[2] for line in raw.decode().splitlines() if
            len(p:=line.split()) >= 3 and p[0].startswith(REPO)}


def deploy(data, refs, provenance):
    names = {name:ids[0] for name, ids in refs.items()}
    names.update({REPO+":trg796b068-%03d"%i:ids[0] for i, ids in enumerate(refs.values(),1)})
    evidence = BASE / "inventory/images-verified.json"
    check(evidence.resolve() == evidence, "linked verification evidence")
    previous = json.loads(evidence.read_text()) if evidence.exists() else {}
    if previous:
        check(all(previous.get(k)==v for k,v in provenance.items()), "image provenance mismatch")
        for n in WORKERS:
            check(previous[n]["worker"]==identity(n), "previous worker mismatch")
    before = {n:records(n) for n in WORKERS}
    for n, existing in before.items():
        check(all(ref not in names or names[ref]==dg for ref,dg in existing.items()), "image conflict")
    for n in WORKERS:
        node_id = identity(n)
        if not names.items() <= before[n].items():
            command("docker","exec","-i",node_id,"ctr","-n","k8s.io","images","import","--local",
                    "--digests","--platform","linux/amd64","--base-name",REPO,"-",data=data,timeout=120)
        installed = records(n)
        check(names.items() <= installed.items(), "missing or mismatched digest")
        state = json.loads(command("docker", "exec", identity(n), "crictl", "images", "-o", "json"))
        mapped = {ref:obj["id"] for obj in state["images"] for ref in (obj["repoDigests"] or [])
                  if ref in refs}
        check(len(mapped)==80 and all(cid in refs[ref] for ref,cid in mapped.items()), "CRI mismatch")
        print(n, "verified", len(mapped), "CRI digests")
        initial = previous[n]["before_count"] if previous else len(before[n])
        provenance[n] = dict(worker=node_id, mapped=dict(sorted(mapped.items())), before_count=initial)
        if previous:
            check(provenance[n] == previous[n], "previous CRI evidence disagrees")
            provenance[n] = previous[n]  # Preserve original ordering and timestamps on disk.
    save("inventory/images.json", json.dumps(refs,indent=2).encode())
    save("inventory/images-verified.json", json.dumps(provenance,indent=2).encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install-dedicated-workers", action="store_true")
    args = parser.parse_args()
    data, refs, provenance = generate(read_source())
    print(provenance)
    save("tmp/images.oci.tar", data)
    if args.install_dedicated_workers:
        deploy(data, refs, provenance)
    guard()
