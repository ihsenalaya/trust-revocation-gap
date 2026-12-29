#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Azure orchestration host only. No local context, credentials or Docker endpoint."""
import argparse
import json
import os
import re
import subprocess
import sys

GROUP = "rg-trg31aks-19d3b7b-261229"
REPO = "trg/buffer"
SOURCE = "https://github.com/ihsenalaya/trust-revocation-gap.git#"
SUBDIR = "experiments/trg-3-1-aks"


def require(condition):
    if not condition:
        raise ValueError


def registry():
    value = os.environ["TRG_ACR"]
    require(re.fullmatch("[a-z][a-z0-9]{4,49}", value))
    return value


def request(commit):
    require(re.fullmatch("[a-f0-9]{40}", commit) and int(commit, 16))
    return dict(type="DockerBuildRequest", dockerFilePath="bufferimage/Dockerfile",
                sourceLocation=SOURCE + commit + ":" + SUBDIR,
                imageNames=[REPO + ":git-" + commit], timeout=600, isPushEnabled=True,
                platform=dict(os="Linux", architecture="amd64"),
                arguments=[dict(name="TRG_GIT_SHA", value=commit, isSecret=False)])


def receipt(result, commit):
    name = request(commit)["imageNames"][0]
    run = result.get("properties", result)
    require(run["status"] == "Succeeded" and len(run["outputImages"]) == 1)
    if run.get("sourceTrigger") and run["sourceTrigger"].get("commitId"):
        require(run["sourceTrigger"]["commitId"] == commit)
    image = run["outputImages"][0]
    require(image["registry"] == (registry() + ".azurecr.io") and image["repository"] == REPO)
    require(REPO + ":" + image["tag"] == name)
    require(re.fullmatch("sha256:[0-9a-f]{64}", image["digest"]))
    run_id = run.get("runId") or result.get("name")
    require(re.fullmatch(r"[a-zA-Z0-9._-]{1,100}", run_id))
    return dict(verified_build_result=True, run_id=run_id, requested_commit=commit,
                image=(registry() + ".azurecr.io") + "/" + REPO + "@" + image["digest"])


def az(*args):
    subscription = os.environ["ARM_SUBSCRIPTION_ID"]
    require(re.fullmatch("[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", subscription))
    proc = subprocess.run(["az", "acr", *args, "--subscription", subscription,
                           "--resource-group", GROUP, "--only-show-errors", "-o", "json"],
                          capture_output=True, timeout=800, check=True)
    return json.loads(proc.stdout)


def submit(commit):
    body = request(commit)
    require(os.environ["TRG_ACR_BUILD_COMMIT"] == commit)
    account = az("show", "--name", registry())
    require(account["name"] == registry() and account["loginServer"] == (registry() + ".azurecr.io") and
            account["location"] == "francecentral" and account["tags"]["campaign"] == GROUP[3:])
    result = az("build", "--registry", registry(), "--no-logs", "--timeout", str(body["timeout"]),
                "--platform", "linux/amd64", "--build-arg", "TRG_GIT_SHA=" + commit,
                "--file", body["dockerFilePath"], "--image", body["imageNames"][0], body["sourceLocation"])
    return receipt(result, commit)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("commit")
    group = p.add_mutually_exclusive_group(required=True)
    for option in ("request", "receipt", "build"):
        group.add_argument("--" + option, action="store_true")
    args = p.parse_args()
    try:
        if args.build:
            out = submit(args.commit)
        elif args.receipt:
            out = receipt(json.load(sys.stdin), args.commit)
        else:
            out = request(args.commit)
        print(json.dumps(out, sort_keys=True))
    except Exception:
        sys.exit("acr_build_or_validation_failed_check_run_before_retry")
