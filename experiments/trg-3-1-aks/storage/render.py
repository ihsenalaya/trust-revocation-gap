# SPDX-License-Identifier: Apache-2.0
"""Strict template interpolation on an Azure operator host. No API connection."""
import os
from pathlib import Path
import re
import string
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from blob import UUID, Fault, check, slug
from safety import TIERS, tier

ROOT = Path(__file__).resolve().parent


def render(kind, env):
    check(kind in ("volume", "deployment", "reserve", "expand-rbac", "job"), "manifest")
    template = (ROOT / (kind + ".yaml")).read_text()
    keys = set(re.findall(r"\$\{([A-Z_0-9]+)\}", template))
    values = {k: env[k] for k in keys}
    if kind in ("volume", "deployment", "reserve", "expand-rbac"):
        minimum = tier(int(env["TRG_LARGEST_BYTES"]), int(env["TRG_PEAK_BPS"]))
        selected = int(env["TRG_GIB"])
        approved = int(env.get("TRG_APPROVED_MAX_GIB", "0"))
        check(selected in TIERS and selected >= minimum and (not approved or
              approved in TIERS and approved >= selected), "capacity_or_budget")
        if kind == "expand-rbac":
            check(approved > selected, "not_authorized")
        if "TRG_CLAIM" in keys:
            check(values["TRG_CLAIM"] in ("trg-buffer", "trg-reserve"), "unapproved_claim")
    for key, value in values.items():
        if key in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID"):
            check(re.fullmatch(UUID, value), "uuid")
        elif key in ("TRG_PRIMARY", "TRG_SECONDARY"):
            check(re.fullmatch("[a-z0-9]{3,24}", value) and values["TRG_PRIMARY"] != values["TRG_SECONDARY"],
                  "account")
        elif key == "TRG_IMAGE":
            check(re.fullmatch("[a-z0-9][a-z0-9.-]*/[a-z0-9._/-]+@sha256:[a-f0-9]{64}", value), "image")
        elif key == "TRG_PLAN_SHA256":
            check(re.fullmatch("[a-f0-9]{64}", value), "plan")
        elif key in ("TRG_CAMPAIGN", "TRG_CLAIM"):
            slug(value)
        else:
            check(re.fullmatch("0|[1-9][0-9]*", value), "quantity")
    return string.Template(template).substitute(values)


if __name__ == "__main__":
    try:
        print(render(sys.argv[1], os.environ))
    except Exception as exc:
        sys.exit(exc.code if isinstance(exc, Fault) else "render_configuration")
