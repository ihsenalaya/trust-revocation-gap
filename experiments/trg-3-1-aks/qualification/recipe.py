# SPDX-License-Identifier: Apache-2.0
"""Single-purpose CSI objects. No arbitrary command, user-defined YAML or cleanup."""
import json
import os
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"bufferimage"), str(ROOT/"storage")]
import pod
import receipt
import render
from aks import GROUP, UUID, key, need, serial, sha
from inventory import NAME, NS, SC

LABELS = {"trg31.io/campaign": GROUP[3:], "trg31.io/task": NAME}
MANAGED = ("Namespace", "StorageClass", "PersistentVolumeClaim", "ServiceAccount", "Role",
           "RoleBinding", "ClusterRole", "ClusterRoleBinding", "Pod")
BINDINGS = ("RoleBinding", "ClusterRoleBinding")
PREPARE = ("Namespace", "ServiceAccount", "Role", "ClusterRole", "StorageClass",
           "PersistentVolumeClaim", *BINDINGS)
# Server-side admission in exactly the scopes where the final objects will live.
# A binding dry run can only resolve a role which already exists.
VALIDATE_BEFORE = {"Namespace": ("ClusterRole",), "ServiceAccount": ("Role",), "StorageClass": BINDINGS}
K = "kubectl --request-timeout=12s "
PREFIX = ["set -eu", "exec 2>/dev/null"]


def objects(env):
    cfg = pod.values(env)
    cluster_ns = dict(apiVersion="v1", kind="Namespace", metadata=dict(name=NS))
    manifests = [(cluster_ns, NS)]
    # Use the exact reviewed volume template, with ownership labels added.
    parts = render.render("volume", cfg).strip().split("\n---\n")
    need(len(parts) == 2, "volume_template")
    manifests.extend(zip(parts, [SC, pod.PVC]))
    manifests.extend((x, x["metadata"]["name"]) for x in pod.role_objects(True))
    manifests.append((pod.pod(cfg), NAME))
    need(len(manifests) == len(MANAGED), "manifest_count")
    all_files = {}
    for kind, (obj, name) in zip(MANAGED, manifests):
        if isinstance(obj, str):
            need("kind: " + kind + "\n" in obj and "  name: " + name + "\n" in obj
                 and obj.count("\nmetadata:\n") == 1, "volume_template")
            body = obj.replace("\nmetadata:\n", "\nmetadata:\n  labels: " + serial(LABELS).decode() + "\n").encode()
            suffix = ".yaml"
        else:
            need(obj["kind"] == kind, "manifest_order")
            obj["metadata"].setdefault("labels", {}).update(LABELS)
            body = serial(obj)
            suffix = ".json"
        all_files[kind] = (name, kind.lower() + suffix, body)
    return all_files


def uid(text):
    need(re.fullmatch(UUID, text), "unsafe_uid")
    return text


def version(text):
    need(re.fullmatch("[0-9]{1,32}", text), "unsafe_version")
    return text


def guard_ns(name, ident):
    return 'test "$(' + K + 'get namespace ' + name + ' -o jsonpath={.metadata.uid})" = ' + uid(ident)


def base(system, created):
    lines = PREFIX + [guard_ns("kube-system", system)]
    if created:
        lines.append(guard_ns(NS, created["Namespace"][0]))
    return lines


def create(client, system, files, kinds, created):
    lines = base(system, created)
    args = {}
    for kind in kinds:
        _, fn, body = files[kind]
        args[fn] = body
        if kind != "Namespace" and "Namespace" in kinds:
            lines.append('test "$(' + K + 'get namespace ' + NS + ' -o jsonpath={.metadata.uid})" = "$owner"')
        for gated in VALIDATE_BEFORE.get(kind, ()):
            need(gated in kinds, "incomplete_dry_run")
            filename = files[gated][1]
            lines.append("if ! " + K + "create --dry-run=server -f " + filename +
                         " -o name >/dev/null; then echo TRG-DENIED-" + gated + "; exit 0; fi")
        lines.extend(["doc=$(" + K + "create -f " + fn + " -o json)",
                      """printf '%s' "$doc" | jq -ec '[.kind,.metadata.name,.metadata.uid,.metadata.resourceVersion,.metadata.labels["trg31.io/task"],.metadata.labels["trg31.io/campaign"]]'"""])
        if kind == "Namespace":
            lines.append("""owner=$(printf '%s' "$doc" | jq -er '.metadata.uid')""")
    lines.append("echo TRG-CREATED")
    logs = client.invoke("launch" if kinds == ("Pod",) else "prepare", "\n".join(lines), args).strip().splitlines()
    for gated in ("ClusterRole", "Role", *BINDINGS):
        need(not logs or logs[-1] != "TRG-DENIED-" + gated, "dry_run_unconfirmed_" + gated)
    need(len(logs) == len(kinds)+1 and logs[-1] == "TRG-CREATED", "creation_ambiguous")
    for kind, line in zip(kinds, logs):
        got, name, ident, rv, label, campaign = json.loads(line)
        need(got == kind and name == files[kind][0] and label == NAME and campaign == GROUP[3:], "not_owned")
        created[kind] = (uid(ident), version(rv))
    need(len(set(v[0] for v in created.values())) == len(created), "uid_collision")


def safe_raw(value):
    # The pinned collector emits fixed terms and irreversible aliases only.
    if isinstance(value, dict):
        need(all(re.fullmatch("[a-z][a-z0-9_]{0,48}", k) for k in value), "unknown_log_field")
        for item in value.values():
            safe_raw(item)
    elif isinstance(value, list):
        for item in value:
            safe_raw(item)
    elif isinstance(value, str):
        need(value in {"trg.aks.buffer/1", "no_workload", "trg-standard-retain", "StandardSSD_LRS",
                       "disk.csi.azure.com", "ReadWriteOnce", "Retain", "not_observed", "trg-buffer",
                       "resize", "continue", "protect", "capacity", "incomplete"}
             or re.fullmatch("([a-f0-9]{40}|(sha256:)?[a-f0-9]{64})", value), "unknown_log_term")
    else:
        need(value is None or type(value) in (int, bool), "unknown_log_value")


def collect(client, system, created, result):
    until = time.monotonic() + 740
    pod_uid = created["Pod"][0]
    lines = base(system, created)
    lines += ["doc=$(" + K + "get pod " + NAME + " -n " + NS + " -o json)",
              """phase=$(printf '%s' "$doc" | jq -er '.status.phase')""",
              """printf '%s' "$doc" | jq -ec '[.metadata.uid,.status.phase,.spec.containers[0].image,.status.containerStatuses[0].restartCount,.status.containerStatuses[0].state.terminated.exitCode]'""",
              'if [ "$phase" = Succeeded ]; then',
              K + "logs -n " + NS + " " + NAME + " -c collector",
              "echo TRG-LOG-END", "fi"]
    while time.monotonic() < until:
        time.sleep(15)
        log = client.invoke("observe", "\n".join(lines)).strip().splitlines()
        ident, phase, image, restarts, exitcode = json.loads(log[0])
        need(ident == pod_uid and image == os.environ["TRG_IMAGE"] and restarts in (None, 0), "pod_drift")
        if phase in ("Running", "Pending"):
            continue
        need(phase in ("Succeeded", "Failed"), "pod_unknown")
        result["terminal"] = True
        if phase == "Failed":
            return None
        need(exitcode == 0 and log[-1] == "TRG-LOG-END" and len(log) == 5, "invalid_terminal_output")
        need(json.loads(log[-2])["pod_uid_sha256"] == key(pod_uid), "log_uid")
        summary = receipt.read_log(log[1:-1])
        need(summary["commit"] == os.environ["TRG_COMMIT"] and image.endswith("@" + summary["image_digest"]),
             "image_mismatch")
        raw = json.loads(log[-2])
        safe_raw(raw)
        result["csi_raw"] = raw
        result["receipt_sha256"] = sha(raw)
        return summary
    raise TimeoutError


def revoke_bindings(client, system, created):
    lines = base(system, created)
    for kind in reversed(BINDINGS):
        ident, rv = created[kind]
        prefix = "/apis/rbac.authorization.k8s.io/v1/"
        if kind == "RoleBinding":
            prefix += "namespaces/" + NS + "/"
        path = prefix + kind.lower() + "s/" + NAME
        options = dict(apiVersion="v1", kind="DeleteOptions",
                       preconditions=dict(uid=uid(ident), resourceVersion=version(rv)))
        lines.append("printf '%s' '" + serial(options).decode() + "' | " + K + "delete --raw=" + path + " -f - >/dev/null")
        name = kind.lower() + "s.rbac.authorization.k8s.io " + NAME
        if kind == "RoleBinding":
            name += " -n " + NS
        lines += ["left=$(" + K + "get " + name + " --ignore-not-found -o name)", 'test -z "$left"']
    lines.append("echo TRG-UNBOUND")
    need(client.invoke("remove_own_bindings", "\n".join(lines)).strip() == "TRG-UNBOUND", "still_bound")


def apply(client, system, out):
    files = objects(os.environ)
    created = {}
    out.update(terminal=False, bindings_removed=False, prepared=False)
    client.remaining(1040)
    create(client, system, files, PREPARE, created)
    out["server_dry_runs"] = ["ClusterRole", "Role", *BINDINGS]
    out.update(prepared=True, object_keys={k: key(v[0]) for k, v in created.items()})
    client.remaining(925)
    create(client, system, files, ("Pod",), created)
    out["object_keys"]["Pod"] = key(created["Pod"][0])
    try:
        summary = collect(client, system, created, out)
    finally:
        if out["terminal"]:
            revoke_bindings(client, system, created)
            out["bindings_removed"] = True
    need(summary is not None, "qualification_failed")
    out.update(csi=summary)
