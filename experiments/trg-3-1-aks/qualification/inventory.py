# SPDX-License-Identifier: Apache-2.0
"""Bounded read-only Kubernetes inventory via the AKS command Pod."""
from collections import Counter
import re
from aks import need, key, sha
from permissions import CREATE, LOCAL, REMOVE, RB

NS = "trg-aks-system"
NAME = "trg-buffer-qualification"
SC = "trg-standard-retain"
DISK = "disk.csi.azure.com"
SYSTEM = {"kube-system", "kube-public", "kube-node-lease", "default", "aks-command"}
ROOTS = {
    "azure-cns", "azure-ip-masq-agent", "azure-cloud-node-manager", "cloud-node-manager",
    "cilium", "cilium-operator", "cilium-envoy", "coredns", "coredns-autoscaler",
    "csi-azuredisk-node", "csi-azurefile-node", "csi-azuredisk-node-win", "csi-azurefile-node-win",
    "azure-wi-webhook-controller-manager", "metrics-server", "konnectivity-agent",
    "konnectivity-agent-autoscaler", "kube-proxy", "azure-cni-networkmonitor",
    "azure-cni-network-monitor", "azure-acns", "azure-network-observability",
    "azure-cni-overlay", "azure-cni", "node-local-dns", "localdns", "azure-node-termination-handler",
}
KINDS = ("Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Pod", "ReplicationController", "Job", "CronJob")
COMMANDS = {
    "ns": ("namespaces", "[.items[]|[.metadata.name,.metadata.uid,.status.phase]]"),
    "nodes": ("nodes", """[.items[]|{uid:.metadata.uid,provider:.spec.providerID,
      version:.status.nodeInfo.kubeletVersion,runtime:.status.nodeInfo.containerRuntimeVersion,
      os:.status.nodeInfo.operatingSystem,arch:.status.nodeInfo.architecture,
      pool:.metadata.labels["kubernetes.azure.com/agentpool"],unschedulable:(.spec.unschedulable//false),
      conditions:(.status.conditions|map({key:.type,value:.status})|from_entries)}]"""),
    "objects": ("deployments.apps,daemonsets.apps,statefulsets.apps,replicasets.apps,pods,replicationcontrollers,"
                "jobs.batch,cronjobs.batch --all-namespaces", """[.items[]|
      (.spec.template.spec//.spec.jobTemplate.spec.template.spec//.spec) as $p |
      {ns:.metadata.namespace,name:.metadata.name,uid:.metadata.uid,kind:.kind,
      owners:[.metadata.ownerReferences[]?|select(.controller==true)|.uid],
      ephemeral:($p.ephemeralContainers//[]|length),
      images:[$p.containers[]?.image,$p.initContainers[]?.image],
      phase:.status.phase}]"""),
    "classes": ("storageclasses.storage.k8s.io", "[.items[]|[.metadata.name,.metadata.uid,.provisioner]]"),
    "drivers": ("csidrivers.storage.k8s.io", "[.items[]|[.metadata.name,.metadata.uid]]"),
    "bound": ("persistentvolumes,persistentvolumeclaims --all-namespaces", "[.items[]|.metadata.uid]"),
    "conflicts": ("clusterroles.rbac.authorization.k8s.io,clusterrolebindings.rbac.authorization.k8s.io",
                  '[.items[]|select(.metadata.name=="trg-buffer-qualification")|.metadata.uid]'),
}


def resource(v):
    if "/" in v:
        group, name = v.split("/")
        return name + "." + group
    return v


def auth():
    for k in CREATE:
        yield ("create", resource(k), k in LOCAL, True)
    for k in REMOVE:
        yield ("delete", resource(k) + "/" + NAME, k == RB+"rolebindings", True)
    yield ("get", "pods/" + NAME + " --subresource=log", True, True)
    yield ("patch", "persistentvolumeclaims/trg-buffer", True, True)
    yield ("get", "persistentvolumeclaims/trg-buffer", True, True)
    yield ("get", "pods/" + NAME, True, True)
    yield ("get", "storageclasses.storage.k8s.io/" + SC, False, True)
    yield ("get", "persistentvolumes", False, True)
    yield ("list", "nodes", False, True)
    for verb, obj, ns in [("get", "secrets", True), ("delete", "persistentvolumes", False),
                          ("delete", "persistentvolumeclaims", True), ("delete", "namespaces", False),
                          ("create", "pods --subresource=exec", True), ("patch", "nodes", False),
                          ("bind", "clusterroles.rbac.authorization.k8s.io/cluster-admin", False),
                          ("escalate", "clusterroles.rbac.authorization.k8s.io", False),
                          ("bind", "clusterroles.rbac.authorization.k8s.io/" + NAME, False),
                          ("bind", "roles.rbac.authorization.k8s.io/" + NAME, True),
                          ("escalate", "roles.rbac.authorization.k8s.io", True)]:
        yield verb, obj, ns, False


def script():
    # Keep only typed allowlisted fields in command results. No labels except pool,
    # no Pod environment, flags, annotations, kubeconfig, Events, or network endpoints.
    lines = ["set -eu", "exec 2>/dev/null", "printf '%s\\n' \"$HOSTNAME\""]
    for obj, projection in COMMANDS.values():
        lines.append("doc=$(kubectl --request-timeout=12s get " + obj + " -o json)")
        lines.append("printf '%s' \"$doc\" | jq -ec '" + projection + "'")
    for verb, obj, ns, _ in auth():
        lines.append("answer=$(kubectl --request-timeout=8s auth can-i " + verb + " " + obj +
                     ((" -n " + NS) if ns else "") + ") || :")
        lines.append(r'case "$answer" in yes) echo 1;; no|no\ *) echo 0;; *) echo 2;; esac')
    lines.append("echo TRG-END")
    return "\n".join(lines)


def parse(log):
    import json
    lines = log.strip().splitlines()
    n = len(COMMANDS)
    need(lines[-1] == "TRG-END" and len(lines) == n + 2 + len(list(auth())), "inventory_truncated")
    result = dict(host=lines[0], checks=lines[n+1:-1])
    for name, line in zip(COMMANDS, lines[1:n+1]):
        result[name] = json.loads(line)
        need(type(result[name]) is list, "inventory_format")
    return result


def native(x, by_uid):
    if x["ns"] != "kube-system" or x["kind"] not in KINDS or x["ephemeral"]:
        return False
    if not x["images"] or not all(i.startswith("mcr.microsoft.com/") for i in x["images"]):
        return False
    for _ in range(3):
        owners = x["owners"]
        if not owners:
            return x["kind"] in ("DaemonSet", "Deployment") and x["name"] in ROOTS
        if len(owners) != 1 or owners[0] not in by_uid:
            return False
        parent = by_uid[owners[0]]
        allowed = {"Pod": ("ReplicaSet", "DaemonSet"), "ReplicaSet": ("Deployment",)}
        if (parent["kind"] not in allowed.get(x["kind"], ()) or parent["ns"] != x["ns"]
                or not x["name"].startswith(parent["name"] + "-")):
            return False
        x = parent
    return False


def review(data, mc, subscription):
    ns = {x[0]: x[1] for x in data["ns"] if x[2] == "Active"}
    clean = set(ns) == SYSTEM and len(ns) == len(data["ns"]) and not data["bound"] and not data["conflicts"]
    aliases, commands, unknown = [], [], []
    by_uid = {x["uid"]: x for x in data["objects"]}
    need(len(by_uid) == len(data["objects"]), "duplicate_uid")
    counts = Counter()
    for x in data["objects"]:
        if x["ns"] == "aks-command":
            if x["kind"] == "Pod" and re.fullmatch("command-[0-9a-f]{12,64}", x["name"]) and not x["ephemeral"]:
                if x["phase"] != "Succeeded":
                    commands.append(x["name"])
                continue
        if native(x, by_uid):
            counts[x["kind"]] += 1
        else:
            unknown.append(sha([x["ns"], x["kind"], x["name"]]))
        aliases.append(sha(x))
    clean = clean and not unknown and commands == [data["host"]] and counts["Pod"] > 0
    classes = [x[0] for x in data["classes"]]
    drivers = [x[0] for x in data["drivers"]]
    clean = clean and all(re.fullmatch(r"default|managed(-csi)?(-premium)?|azurefile(-csi)?(-premium)?|azureblob-[a-z0-9-]+", c)
                          for c in classes) and SC not in classes
    checks = data["checks"]
    expected = [str(int(need_it)) for _, _, _, need_it in auth()]
    negative = [i for i, v in enumerate(expected) if v == "0"]
    bad = [i for i, v in enumerate(expected) if checks[i] != v]
    nodes, versions = [], []
    healthy = len(data["nodes"]) == 2
    for node in data["nodes"]:
        provider = node["provider"].lower().split("/")
        cond = node["conditions"]
        good = (len(provider) >= 12 and provider[:4] == ["azure:", "", "", "subscriptions"]
                and provider[4] == subscription and provider[5] == "resourcegroups"
                and key(provider[6]) == mc["node_group_sha256"] and provider[7:10] ==
                ["providers", "microsoft.compute", "virtualmachinescalesets"] and node["pool"] == "system"
                and node["os"] == "linux" and node["arch"] == "amd64" and not node["unschedulable"]
                and node["version"] == "v" + mc["version"] and cond.get("Ready") == "True"
                and all(cond.get(k) == "False" for k in ("DiskPressure", "PIDPressure", "MemoryPressure")))
        version = node["runtime"]
        good = good and bool(re.fullmatch(r"containerd://[0-9]+[.][0-9]+[.][0-9]+[a-zA-Z0-9._+-]*", version))
        healthy = healthy and good
        nodes.append(sha([node["uid"], node["provider"], node["version"], version]))
        versions.append(version if good else "unverified")
    healthy = healthy and len(set(nodes)) == 2
    identity = dict(cluster=mc, namespaces=sorted((n, key(u)) for n, u in ns.items() if n in SYSTEM),
                    nodes=sorted(nodes), objects=sorted(aliases), classes=sorted(map(sha, data["classes"])),
                    drivers=sorted(map(sha, data["drivers"])))
    gates = dict(private_aks=True, two_ready=healthy, disk_csi=DISK in drivers, foreign_free=bool(clean),
                 read_ok=True, bootstrap_ok=not bad, least_privilege=not set(bad).intersection(negative))
    return dict(inventory_sha256=sha(identity), admission=gates, nodes=len(nodes), runtime=sorted(versions),
                namespaces=len(data["ns"]), native_counts=dict(counts), unknown_count=len(unknown),
                unknown_sha256=sorted(unknown), disks_or_claims=len(data["bound"]), class_count=len(classes),
                auth_mismatches=bad, versions=mc["version"], system_uid_sha256=key(ns.get("kube-system", "")))
