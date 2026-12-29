#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Render private qualification manifests. Does not connect to any cluster."""
import argparse
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "storage"))
from blob import check
from safety import CLASS, NS, tier

SA = "trg-collector"
PVC = "trg-buffer"
NAME = "trg-buffer-qualification"
GROUP = "rbac.authorization.k8s.io"
COMMAND = ["python3", "-I", "-B", "-S", "/opt/trg/bufferimage/qualify.py"]


def role_objects(include_sa):
    ns = {"namespace": NS}
    if include_sa:
        yield dict(apiVersion="v1", kind="ServiceAccount", metadata=dict(ns, name=SA),
                   automountServiceAccountToken=False)
    local = [
        dict(apiGroups=[""], resources=["persistentvolumeclaims"], resourceNames=[PVC], verbs=["get", "patch"]),
        dict(apiGroups=[""], resources=["pods"], resourceNames=[NAME], verbs=["get"]),
    ]
    global_ = [
        dict(apiGroups=["storage.k8s.io"], resources=["storageclasses"], resourceNames=[CLASS], verbs=["get"]),
        dict(apiGroups=[""], resources=["persistentvolumes"], verbs=["get"]),
        dict(apiGroups=[""], resources=["nodes"], verbs=["list"]),
    ]
    for kind, rules, scope in [("Role", local, ns), ("ClusterRole", global_, {})]:
        meta = dict(scope, name=NAME)
        yield dict(apiVersion=GROUP + "/v1", kind=kind, metadata=meta, rules=rules)
        yield dict(apiVersion=GROUP + "/v1", kind=kind + "Binding", metadata=meta,
                   roleRef=dict(apiGroup=GROUP, kind=kind, name=NAME),
                   subjects=[dict(ns, kind="ServiceAccount", name=SA)])


def values(env):
    keys = ("TRG_GIB", "TRG_APPROVED_MAX_GIB", "TRG_LARGEST_BYTES", "TRG_PEAK_BPS",
            "TRG_COMMIT", "TRG_IMAGE", "TRG_ACR")
    v = {k: env[k] for k in keys}
    check(v["TRG_GIB"] == "128" and v["TRG_APPROVED_MAX_GIB"] == "256", "budget")
    check(all(re.fullmatch(r"[1-9][0-9]{0,12}", v[k]) for k in keys[2:4]), "size")
    check(tier(int(v["TRG_LARGEST_BYTES"]), int(v["TRG_PEAK_BPS"])) == 128, "unqualified_tier")
    check(re.fullmatch("[0-9a-f]{40}", v["TRG_COMMIT"]) and int(v["TRG_COMMIT"], 16), "revision")
    check(re.fullmatch("[a-z][a-z0-9]{4,49}", v["TRG_ACR"]), "registry")
    check(re.fullmatch(re.escape(v["TRG_ACR"] + ".azurecr.io") + r"/trg/buffer@sha256:[0-9a-f]{64}", v["TRG_IMAGE"]), "digest")
    return dict(v, TRG_CLAIM=PVC)


def pod(env):
    v = values(env)
    variables = [dict(name=k, value=text) for k, text in v.items()]
    for key, path in (("POD_NAME", "metadata.name"), ("POD_UID", "metadata.uid")):
        variables.append(dict(name=key, valueFrom=dict(fieldRef=dict(fieldPath=path))))
    c = dict(name="collector", image=v["TRG_IMAGE"], imagePullPolicy="IfNotPresent",
             command=COMMAND, env=variables,
             resources=dict(requests={"cpu": "50m", "memory": "96Mi", "ephemeral-storage": "16Mi"},
                            limits={"cpu": "500m", "memory": "256Mi", "ephemeral-storage": "64Mi"}),
             securityContext=dict(readOnlyRootFilesystem=True, allowPrivilegeEscalation=False,
                                  capabilities={"drop": ["ALL"]}),
             volumeMounts=[dict(name="buffer", mountPath="/buffer")])
    spec = dict(serviceAccountName=SA, restartPolicy="Never", automountServiceAccountToken=True,
                activeDeadlineSeconds=720, terminationGracePeriodSeconds=20,
                nodeSelector={"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
                securityContext=dict(runAsNonRoot=True, runAsUser=10001, runAsGroup=10001,
                                     fsGroup=10001, fsGroupChangePolicy="OnRootMismatch",
                                     seccompProfile=dict(type="RuntimeDefault")),
                containers=[c], volumes=[dict(name="buffer", persistentVolumeClaim=dict(claimName=PVC))])
    return dict(apiVersion="v1", kind="Pod", metadata=dict(name=NAME, namespace=NS,
                labels={"app.kubernetes.io/name": NAME}), spec=spec)


if __name__ == "__main__":
    cmd = argparse.ArgumentParser()
    cmd.add_argument("part", choices=["pod", "rbac", "rbac-existing-sa"], nargs="?", default="pod")
    args = cmd.parse_args()
    try:
        if args.part == "pod":
            obj = pod(os.environ)
        else:
            obj = dict(apiVersion="v1", kind="List", items=list(role_objects(args.part == "rbac")))
        print(json.dumps(obj, sort_keys=True))
    except Exception:
        sys.exit("invalid_buffer_configuration")
