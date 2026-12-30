"""Assemble the explicit, public-only BuildKit context. No Azure operations."""
from pathlib import Path
import argparse
from hashlib import sha256
import re

HERE = Path(__file__).resolve().parent
EXPERIMENTS = HERE.parents[1]
AKS = EXPERIMENTS / "trg-3-1-aks"


def files(root):
    parents = root / "adaptive88/multitrust.sha256"
    for line in parents.read_text().splitlines():
        digest, name = line.split("  ")
        if not re.fullmatch(r"[a-z0-9._/-]+", name) or ".." in name or name.startswith("/"):
            raise ValueError("multitrust filename")
        key = "multitrust/" + name
        raw = (root / key).read_bytes()
        if sha256(raw).hexdigest() != digest:
            raise ValueError("multitrust pin")
        yield key, raw
    for name in ("adaptive88/multitrust.sha256", "p5q/fetch.py", "hc/extend.py",
                 "direct88/p14fix/barrier.go", "direct88/p14fix/barrier_test.go",
                 "direct88/p14fix/order.patch"):
        yield name, (root / name).read_bytes()
    for name in ("overlay.py", "admission32.go", "admission32_test.go", "state32.go", "state32_test.go",
                 "fence32/fence.go", "fence32/intent.go", "fence32/fence_test.go"):
        yield "controller32/" + name, (HERE.parent / "controller" / name).read_bytes()
    old = EXPERIMENTS / "trg-3-1-ebpf-enforcement/lecture"
    pins = dict((k, v) for v, k in (x.split("  ") for x in (old / "SHA256SUMS").read_text().splitlines()))
    for name in ("admission/guard.go", "admission/guard_test.go", "admission/source.go"):
        raw = (old / name).read_bytes()
        if sha256(raw).hexdigest() != pins[name]:
            raise ValueError(name)
        yield name, raw
    for name in ("Dockerfile", "seed32.go", "prepare32.py"):
        yield name, (HERE / name).read_bytes()


def materialize(root, dest):
    material = dict(files(root))
    digests = {name: sha256(value).hexdigest() for name, value in material.items()}
    manifest = "".join(f"{digest}  {name}\n" for name, digest in sorted(digests.items()))
    if dest is not None:
        dest.mkdir()
        for name, body in material.items():
            (dest / name).parent.mkdir(exist_ok=True, parents=True)
            with (dest / name).open("xb") as f:
                f.write(body)
    return sha256(manifest.encode("ascii")).hexdigest()


if __name__ == "__main__":
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--aks-root", type=Path, default=AKS)
    p.add_argument("--dest", type=Path)
    opt = p.parse_args()
    print(materialize(opt.aks_root, opt.dest))

