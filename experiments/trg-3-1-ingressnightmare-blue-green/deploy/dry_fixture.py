# SPDX-License-Identifier: Apache-2.0
"""Render both arms entirely offline. No Kubernetes secrets or signing keys."""
import datetime
import hashlib
import json
from pathlib import Path
import runpy
import sys

here = Path(__file__).resolve().parent
render = runpy.run_path(str(here / "render.py"))
pki = runpy.run_path(str(here / "pki.py"))
images = json.loads((here.parent / "checks/acr.json").read_bytes())["images"]
config = dict(run="loopback", blue=render["BLUE"], green=render["GREEN"],
              key=pki["b64"](bytes(range(32))))
for role in ("bench", "agent", "control"):
    image = images[role]
    if not image["manifest_verified"] or image["role"] != role:
        raise ValueError("unverified fixture")
    config[role] = "lab.invalid/" + role + "@" + image["digest"]
for role in ("guard", "blue", "green"):
    # Synthetic CA only. No private material enters the fixture.
    cert = pki["certificate"](datetime.datetime.now(datetime.timezone.utc), "test " + role)[1]
    config[role + "_ca"] = pki["b64"](cert.public_bytes(pki["ser"].Encoding.PEM))


def arm(name):
    c = dict(config, arm=name)
    docs = render["render"](c) + [render["web"](c, stage) for stage in ("suspend", "green")]
    if any(d["kind"] in ("Secret", "Pod", "Node") for d in docs):
        raise ValueError("forbidden object")
    return docs


fixture = {k: arm(k) for k in ("R", "E")}
Path(sys.argv[1]).write_text(json.dumps(fixture, sort_keys=True))
for docs in fixture.values():
    for obj in docs:
        for wh in obj.get("webhooks", []):
            wh["clientConfig"]["caBundle"] = "<synthetic>"
print("NORMALIZED_SHA256", hashlib.sha256(json.dumps(fixture, sort_keys=True).encode()).hexdigest())
