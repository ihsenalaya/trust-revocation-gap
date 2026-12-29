#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Render, never submit, the locked inventory mount and an inactive controller."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render as r


def objects(data, registry, workers, backend, cilium):
    r.require(re.fullmatch(r"[a-z0-9][a-z0-9-]{3,49}\.azurecr\.io", registry), "registry")
    r.require(workers in (1, 2, 4, 8) and backend in ("B", "C") and cilium in ("0", "1"), "options")
    r.require(0 < len(data) < 900000, "inventory size")
    plan = json.loads(data, object_pairs_hook=r.unique)
    r.require(plan["version"] == 1 and plan["action"] in ("evict", "quarantine", "audit")
              and plan["mode"] in ("native", "controlled") and type(plan["targets"]) is list
              and 1 <= len(plan["targets"]) <= 80, "invalid inventory")
    r.require(plan["action"] != "audit" or (backend == "B" and cilium == "0"), "unexpected protection in audit")
    digest = hashlib.sha256(data).hexdigest()
    cm = r.obj("v1", "ConfigMap", "trg-multitrust-plan", r.SYSTEM, immutable=True,
               data={"plan.json": data.decode("utf-8")})
    ns, name, sa, app, path = r.TARGETS["controller"]
    labels = {"app.kubernetes.io/name": name, r.LABEL: "controller"}
    env = {"TRG31_PLAN": "/etc/trg/plan.json", "TRG31_BACKEND": backend, "TRG31_CILIUM": cilium}
    container = dict(name=app, image=registry+"/"+path+"@sha256:"+r.FIXED["controller"],
                     imagePullPolicy="IfNotPresent", command=["/trg-controller"],
                     args=["--max-concurrent-reconciles="+str(workers)],
                     ports=[dict(name="metrics", containerPort=8080), dict(name="probe", containerPort=8081)],
                     env=[dict(name=k, value=v) for k, v in env.items()],
                     readinessProbe=dict(httpGet=dict(path="/readyz", port="probe"), periodSeconds=3),
                     volumeMounts=[dict(name="plan", mountPath="/etc/trg", readOnly=True)],
                     resources=dict(requests={"cpu": "100m", "memory": "128Mi"},
                                    limits={"cpu": "1", "memory": "512Mi"}),
                     securityContext={"runAsNonRoot": True, "runAsUser": 10001, "allowPrivilegeEscalation": False,
                                      "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
                                      "seccompProfile": {"type": "RuntimeDefault"}})
    pod = dict(serviceAccountName=sa, containers=[container],
               nodeSelector={"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
               volumes=[dict(name="plan", configMap=dict(name=cm["metadata"]["name"]))])
    template = dict(metadata=dict(labels=labels, annotations={"trg31.io/plan-sha256": digest}), spec=pod)
    deployment = r.obj("apps/v1", "Deployment", name, ns, spec=dict(replicas=0, strategy={"type": "Recreate"},
        selector=dict(matchLabels=labels), template=template))
    deployment["metadata"]["labels"] = labels
    return r.items([cm, deployment])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--workers", type=int, required=True)
    parser.add_argument("--backend", choices=["B", "C"], required=True)
    parser.add_argument("--cilium", choices=["0", "1"], required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("out", type=Path)
    p = parser.parse_args()
    r.write(p.out, objects(p.plan.read_bytes(), p.registry, p.workers, p.backend, p.cilium))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError):
        sys.exit("invalid input or inaccessible output")
