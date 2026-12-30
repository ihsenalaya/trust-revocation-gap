# SPDX-License-Identifier: Apache-2.0
"""À exécuter uniquement à la construction Linux. Trois sources publiques autorisées."""
from hashlib import sha256
from pathlib import Path
import urllib.request

BASE=("https://raw.githubusercontent.com/ihsenalaya/trust-revocation-gap/"
      "19d3b7bb60a951c29bf20e89963715da3588b602/experiments/trg-3-1-ingressnightmare-blue-green/traffic/")
PINS={
    "spec.py":"9c17ecec854d94346e463fcc4ffd76ac7027fe1db260b6c7c1c15b4bf8287843",
    "generator.py":"a329e98aca1fa9c6bb383abb4db510df9eb2fb212a6401ad6ecc915b07b960c2",
    "verify.py":"e9e3d2c38dc894db5255f7f894d41d8e99489e8a48f821a5b142711c818ef2c8"
}


class Strict(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):
        return None


if __name__=="__main__":
    root=Path("/opt/parent")
    root.mkdir(mode=0o755)
    try:
        for name,pin in PINS.items():
            with urllib.request.build_opener(Strict()).open(BASE+name,timeout=20) as response:
                data=response.read(262145)
                if response.status!=200 or len(data)>262144 or sha256(data).hexdigest()!=pin:
                    raise ValueError()
            with (root/name).open("xb") as target:
                target.write(data)
            (root/name).chmod(0o444)
    except Exception:
        raise SystemExit("REFUS_SOURCE")
