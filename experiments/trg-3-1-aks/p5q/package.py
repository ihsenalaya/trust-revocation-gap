# SPDX-License-Identifier: Apache-2.0
"""Render P5 qualification objects in the pinned ACR driver image. No live calls."""
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, "/p5")
import arm
import images
from src import p5, p5_live

OUT = Path("/release/experiments/trg-3-1-aks/p5q")
CAMPAIGN = "trg31-p5q"
SINK = "trg-q1"
ACCOUNT = "q1-collector"
COLLECTOR = "p5q-collector"
RBAC = "rbac.authorization.k8s.io"
GROUP = "trust.trustgap.io"
NETWORK = "networking.k8s.io/v1"
PIN = "e5333086be9cd9c85f3dfdd6cd43c23b279e103ee5fdc0115d540d0ff7f48664"
REGISTRY = "$" + "{REGISTRY}"
HOST = "p5-render.invalid"
TARGETS = {"PeriodicUniform": "trg31-p5q-u", "Adaptive": "trg31-p5q-a"}


def need(test, code):
    if not test:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode()


def item(version, kind, ns, name, **fields):
    return dict(apiVersion=version, kind=kind, metadata=dict(namespace=ns, name=name), **fields)


def grant(group, resource, verbs, names=None):
    entry = dict(apiGroups=[group], resources=[resource], verbs=verbs.split())
    if names:
        entry["resourceNames"] = names
    return entry


def access(ns, names):
    # The adapter lists Pods and ReplicaSets. The operator uses informers
    # for Deployments, assessments and ConfigMaps in this single namespace.
    # Kubernetes cannot apply resourceNames to create. The adapter verifies
    # absence and the exact named ConfigMap before issuing its sole POST.
    role = item(RBAC + "/v1", "Role", ns, "p5q-observer", rules=[
        grant("", "pods", "list"),
        grant("apps", "replicasets", "list"),
        grant("apps", "deployments", "get list watch"),
        grant("", "configmaps", "get list watch create"),
        grant("", "events", "create patch"),
        grant(GROUP, "artifacttrustassessments", "get list watch"),
        grant(GROUP, "artifacttrustassessments/status", "get update", names),
    ])
    binding = item(RBAC + "/v1", "RoleBinding", ns, "p5q-observer",
                   roleRef=dict(apiGroup=RBAC, kind="Role", name="p5q-observer"),
                   subjects=[dict(kind="ServiceAccount", namespace=SINK, name=ACCOUNT)])
    return role, binding


def lab(strategy, ns, pair, variants):
    account = item("v1", "ServiceAccount", ns, "workload", automountServiceAccountToken=False)
    deny = item(NETWORK, "NetworkPolicy", ns, "p5q-deny",
                spec=dict(podSelector=dict(matchLabels={p5_live.LABEL: CAMPAIGN}),
                          policyTypes=["Ingress", "Egress"], ingress=[], egress=[]))
    # The historical validator requires a legal registry in a digest ref.
    # Substitute only the registry hostname, then prove a round trip through
    # a different registry against the same manifest builder as the live arm.
    def generate(host):
        refs = [host + "/trg/p5@" + v["manifest"] for v in variants]
        _, deps, atas = p5_live.manifests(ns, CAMPAIGN, refs, pair, strategy, 18773, "")
        return deps, atas

    deps, atas = generate(HOST)
    names = []
    for slot, version, dep, ata in zip(p5.SLOTS, variants, deps, atas, strict=True):
        name = "p5-" + slot
        labels = {p5_live.LABEL: CAMPAIGN, p5_live.APP: slot}
        need(dep["metadata"] == ata["metadata"] == dict(namespace=ns, name=name, labels=labels),
             "slot identity")
        names.append(name)
        d = dep["spec"]
        need(d["replicas"] == 1 and d["selector"] == dict(matchLabels=labels)
             and d["template"]["metadata"]["labels"] == labels, "selection")
        pod = d["template"]["spec"]
        c, = pod["containers"]
        need(pod["serviceAccountName"] == "workload" and pod["automountServiceAccountToken"] is False
             and c["name"] == "target" and c["command"] == ["/bin/sh", "-c", "exec sleep 86400"]
             and c["imagePullPolicy"] == "IfNotPresent", "inert workload")
        arm._pod_spec(pod, pod)
        spec = ata["spec"]
        need(spec["workload"] == dict(kind="Deployment", name=name, namespace=ns)
             and spec["criticality"] == p5.SLOTS[slot] and spec["schedulingStrategy"] == strategy
             and spec["stalenessBudget"] == ("6s" if strategy == "PeriodicUniform" else "9s")
             and spec["sources"] == [dict(type="ControlledEvidence", degradedCeiling="9s",
                                          untrustedCeiling="120s")]
             and spec["enforcementPolicy"] == dict(onRevoked="audit", onDegraded="audit",
                                                  onUntrusted="audit"), "native pilot")
        suffix = "/trg/p5@" + version["manifest"]
        need(c["image"] == spec["artifactRef"] == HOST + suffix, "image binding")
        c["image"] = spec["artifactRef"] = REGISTRY + suffix
    need(len(set(names)) == 12, "status scope")
    sentinel = "check.azurecr.io"
    check = encode([deps, atas]).decode()
    need(check.count(REGISTRY) == 24 and HOST not in check
         and check.replace(REGISTRY, sentinel).encode() == encode(generate(sentinel)), "round trip")
    return [account, deny], [*access(ns, names), *deps, *atas]


def collector():
    blob = Path("first/objects.yaml").read_bytes()
    need(sha(blob) == PIN, "Q1 template")
    objects = [json.loads(chunk) for chunk in blob.split(b"\n---\n")]
    pod, = [d for d in objects if d["kind"] == "Pod" and d["metadata"]["name"] == ACCOUNT]
    net, = [d for d in objects if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "q1-sink"]
    labels = {"p5q-role": "collector"}
    pod["metadata"] = dict(namespace=SINK, name=COLLECTOR, labels=labels)
    net["metadata"] = dict(namespace=SINK, name=COLLECTOR)
    net["spec"].update(ingress=[], podSelector=dict(matchLabels=labels))
    need(net["spec"]["policyTypes"] == ["Ingress", "Egress"] and len(net["spec"]["egress"]) == 2,
         "collector policy")
    spec = pod["spec"]
    need(spec["serviceAccountName"] == ACCOUNT and spec["automountServiceAccountToken"] is True
         and spec["restartPolicy"] == "Never", "collector scope")
    # Keep any node-level constraints. The RWO CSI claim supplies the PV's
    # topology. No affinity to a client, previous trial, or unrelated Pod.
    affinity = spec["affinity"]
    need(set(affinity) <= {"podAffinity", "nodeAffinity"}, "collector placement")
    del affinity["podAffinity"]
    if not affinity:
        del spec["affinity"]
    spec["activeDeadlineSeconds"] = 650
    spec["terminationGracePeriodSeconds"] = 90
    spec["securityContext"]["fsGroupChangePolicy"] = "OnRootMismatch"
    c, = spec["containers"]
    need(c["name"] == "measure" and c["image"] == "$" + "{TRG_DECISION_IMAGE}", "collector image")
    old, projected, disk = spec["volumes"]
    code, token, claim = c["volumeMounts"]
    need(old == dict(name="code", configMap=dict(name="q1-code")) and code["name"] == "code"
         and projected["name"] == token["name"] == "azure" and token["readOnly"] is True
         and token["mountPath"] == "/var/run/trg/azure"
         and disk["persistentVolumeClaim"]["claimName"] == "q1-evidence"
         and claim == dict(name="evidence", mountPath="/evidence"), "collector storage")
    spec["volumes"] = [projected, disk]
    c["volumeMounts"] = [token, dict(claim, subPath="p5q-only")]
    c["command"] = ["python3", "-I", "-B", "/p5/run.py"]
    c["image"] = "$" + "{P5_IMAGE}"
    c["env"].append(dict(name="REGISTRY", value=REGISTRY))
    env = {e["name"]: e for e in c["env"]}
    need(env["ROLE"]["value"] == "collector" and env["POD_UID"]["valueFrom"]["fieldRef"]["fieldPath"]
         == "metadata.uid" and len(env) == len(c["env"]) == 9, "environment")
    for key in ("TRG_PRIMARY", "TRG_SECONDARY", "TRG_PRIMARY_CLIENT_ID", "TRG_SECONDARY_CLIENT_ID",
                "AZURE_TENANT_ID", "REVISION", "REGISTRY"):
        need(env[key]["value"] == "$" + "{" + key + "}", "input placeholder")
    return [net, pod]


def parts():
    variants = list(images.variants())
    pair = arm.pilot_pair()
    need(arm.TARGETS == TARGETS and list(p5.SLOTS) == [v["slot"] for v in variants]
         and pair["pair_id"] == "p5-120-08" and pair["budget_cpm"] == 120
         and sorted(pair["order"]) == sorted(TARGETS), "pair")
    need(len({v["manifest"] for v in variants}) == 12 and
         all(re.fullmatch("sha256:[a-f0-9]{64}", v["manifest"]) for v in variants), "manifests")
    groups = {}
    for strategy in pair["order"]:
        ns = TARGETS[strategy]
        groups[ns + "/accounts"], groups[ns + "/bench"] = lab(strategy, ns, pair, variants)
    groups[SINK] = collector()
    return groups


def write(groups):
    files = {}
    for directory, objects in groups.items():
        names = []
        for obj in objects:
            meta = obj["metadata"]
            need(meta["namespace"] == directory.split("/")[0] and obj["kind"] not in
                 ("ConfigMap", "Secret", "Namespace", "ClusterRole", "ClusterRoleBinding"), "scope")
            name = obj["kind"].lower() + "-" + meta["name"] + ".yaml"
            need(name not in names, "collision")
            names.append(name)
            files[directory + "/" + name] = encode(obj)
        # Keep the external RoleBinding subject in trg-q1.
        files[directory + "/kustomization.yaml"] = encode(dict(
            apiVersion="kustomize.config.k8s.io/v1beta1", kind="Kustomization", resources=names))
    need(len(groups) == 5 and len(files) == 63, "bundle count")
    OUT.mkdir(parents=True)
    for name, raw in files.items():
        target = OUT / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as f:
            f.write(raw)
    pins = {k: sha((OUT / k).read_bytes()) for k in files}
    need(all(pins[k] == sha(raw) for k, raw in files.items()), "bundle readback")
    print("P5Q_BUNDLE", json.dumps(dict(objects=len(files)-len(groups), directories=list(groups),
          spec=sha(encode(pins)), pair=arm.pilot_pair()["pair_id"]), sort_keys=True))


if __name__ == "__main__":
    write(parts())
