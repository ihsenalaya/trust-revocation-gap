#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline renderer. No Kubernetes or GitHub client, no auto-discovery."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

FLUX = "v2.10.2"
RELEASE_SHA = "428a968ef6b2bcb3c2b9b99ec03add8cf2384374c2df3fedb2e8c32e3c8fc374"
RELEASE_URL = "https://github.com/fluxcd/flux2/releases/download/" + FLUX + "/install.yaml"
IMAGES = {
    "source-controller": "sha256:95176e94eee32d5b341b68be50c593ba43ce4952ae1d106bfb3678a11b5d5fa8",
    "kustomize-controller": "sha256:2df270a6b7fcb10c0a09982d04436ff2c75d4ea02f5e91ba78d6d6cf81e79c68",
}
SRC = "source.toolkit.fluxcd.io"
KUS = "kustomize.toolkit.fluxcd.io"
SOURCE_RESOURCES = ["gitrepositories", "helmrepositories", "helmcharts", "ocirepositories", "buckets"]
RBAC = "rbac.authorization.k8s.io/v1"
ADMISSION = "admissionregistration.k8s.io/v1"
OPS = "trg-aks-flux"
SYSTEM = "trg-aks-system"
REPO = "https://github.com/ihsenalaya/trust-revocation-gap"
BRANCH = "experiments/trg-3-1-aks"
PATH = BRANCH + "/gitops/manifests/"
TARGETS = {
    # Channel -> namespace, deployment, service account, container and ACR repository.
    "controller": (SYSTEM, "trg-controller", "trg-controller", "controller", "trg/multitrust"),
    "green": ("trg31-bg", "green", "green", "controller", "trg/ingress-nginx/controller"),
}
FIXED = {
    "controller": "2ecfc319495a1aaac52c386890f9bba92bbd5497fef15d43609b21f975ed5bd7",
    "green": "5c2a1b6c03c4d18ecf14685d21a32bf6763a022f6f8cc07e9578f6cd5eca6180"
}
SOURCE_SA = "source-controller"
KUSTOMIZE_SA = "kustomize-controller"
LABEL = "trg31.io/gitops"
REQUEST = "reconcile.fluxcd.io/requestedAt"
UID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
SHA = r"[0-9a-f]{64}"
TOKEN = r"[a-z0-9][a-z0-9-]{0,40}"


def require(value, message):
    if not value:
        raise ValueError(message)


def unique(items):
    result = dict(items)
    require(len(items) == len(result), "duplicate key")
    return result


def read(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique)


def dump(obj):
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":"), sort_keys=True, allow_nan=False)


def sha(obj):
    return hashlib.sha256(dump(obj).encode()).hexdigest()


def write(path, obj):
    with Path(path).open("x", encoding="ascii") as out:
        out.write(dump(obj) + "\n")


def crds(release):
    require(hashlib.sha256(release).hexdigest() == RELEASE_SHA, "unknown Flux release")
    names = {r + "." + SRC for r in SOURCE_RESOURCES} | {"kustomizations." + KUS}
    docs = []
    for doc in re.split(r"^---$", release.decode(), flags=re.M):
        if "\nkind: CustomResourceDefinition\n" not in doc:
            continue
        found = re.search(r"^  name: ([a-z.]+)$", doc, flags=re.M)
        if found and found[1] in names:
            names.remove(found[1])
            docs.append(doc.strip() + "\n")
    require(not names, "incomplete CRDs")
    return "---\n".join(docs)


def obj(api, kind, name, ns=OPS, **fields):
    metadata = dict(name=name)
    if ns:
        metadata.update(namespace=ns)
    return dict(apiVersion=api, kind=kind, metadata=metadata, **fields)


def items(objects):
    return {"apiVersion": "v1", "kind": "List", "items": list(objects)}


def role(sa, namespace, rules):
    yield obj(RBAC, "Role", sa, namespace, rules=rules)
    yield obj(RBAC, "RoleBinding", sa, namespace,
              roleRef=dict(apiGroup=RBAC.split("/")[0], kind="Role", name=sa),
              subjects=[dict(kind="ServiceAccount", name=sa, namespace=OPS)])


def rule(group, resources, verbs, names=()):
    r = dict(apiGroups=[group], resources=resources, verbs=verbs.split())
    if names:
        r["resourceNames"] = list(names)
    return r


def deployment(name):
    source = name == SOURCE_SA
    args = ["--watch-all-namespaces=false", "--log-encoding=json", "--log-level=info",
            "--enable-leader-election=false", "--concurrent=1"]
    if source:
        args += ["--storage-path=/data", "--storage-adv-addr=source-controller.$(RUNTIME_NAMESPACE).svc.cluster.local."]
    else:
        args += ["--no-cross-namespace-refs=true", "--no-remote-bases=true", "--default-service-account=default",
                 "--feature-gates=DisableConfigWatchers=true,DirectSourceFetch=true,StrictPostBuildSubstitutions=true"]
    vols = ["tmp", "data"] if source else ["tmp"]
    ports = [dict(name="healthz", containerPort=9440), dict(name="metrics", containerPort=8080)]
    if source:
        ports.append(dict(name="http", containerPort=9090))
    container = dict(name="manager", args=args, image="ghcr.io/fluxcd/" + name + "@" + IMAGES[name],
                     imagePullPolicy="IfNotPresent", ports=ports,
                     env=[dict(name="RUNTIME_NAMESPACE", valueFrom=dict(fieldRef=dict(fieldPath="metadata.namespace"))),
                          dict(name="GOMEMLIMIT", value="800MiB"), dict(name="TUF_ROOT", value="/tmp/.sigstore")],
                     readinessProbe=dict(httpGet=dict(path="/readyz", port="healthz")),
                     livenessProbe=dict(httpGet=dict(path="/healthz", port="healthz"), initialDelaySeconds=20),
                     volumeMounts=[dict(name=v, mountPath="/"+v) for v in vols],
                     resources={"requests": {"cpu": "100m", "memory": "128Mi"},
                                "limits": {"cpu": "1", "memory": "1Gi"}},
                     securityContext={"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                      "capabilities": {"drop": ["ALL"]}, "runAsNonRoot": True,
                                      "seccompProfile": {"type": "RuntimeDefault"}})
    pod = dict(serviceAccountName=name, securityContext={"fsGroup": 1337}, containers=[container],
               nodeSelector={"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
               volumes=[dict(name=v, emptyDir={"sizeLimit": "2Gi"}) for v in vols])
    labels = {"app": name}
    return obj("apps/v1", "Deployment", name, spec=dict(replicas=1, strategy={"type": "Recreate"},
        selector=dict(matchLabels=labels), template=dict(metadata=dict(labels=labels), spec=pod)))


def pin(channel):
    return "trg-pin-" + channel


def identity(channel):
    return "trg-sync-" + channel


def resources(channels):
    ns = obj("v1", "Namespace", OPS, None)
    ns["metadata"]["labels"] = {"pod-security.kubernetes.io/enforce": "restricted", LABEL: "bootstrap"}
    yield ns
    for name in IMAGES:
        yield obj("v1", "ServiceAccount", name)
    views = rule(SRC, SOURCE_RESOURCES, "get list watch")
    events = rule("", ["events"], "create patch")
    names = [identity(channel) for channel in channels]
    yield from role(SOURCE_SA, OPS, [
        views, events,
        rule(SRC, ["gitrepositories", "gitrepositories/status", "gitrepositories/finalizers"], "patch update", names),
    ])
    yield from role(KUSTOMIZE_SA, OPS, [
        rule(SRC, ["gitrepositories"], "get", names),
        rule(KUS, ["kustomizations"], "get list watch"),
        rule(KUS, ["kustomizations", "kustomizations/status", "kustomizations/finalizers"], "patch update", names),
        rule("", ["serviceaccounts"], "get impersonate", names), events,
    ])
    for channel in channels:
        sa = identity(channel)
        yield obj("v1", "ServiceAccount", sa, automountServiceAccountToken=False)
        yield from role(sa, SYSTEM, [rule("", ["configmaps"], "get patch", [pin(channel)])])
        stub = obj("v1", "ConfigMap", pin(channel), SYSTEM, data={})
        stub["metadata"]["labels"] = {LABEL: channel}
        yield stub
    yield obj("v1", "Service", SOURCE_SA,
              spec=dict(selector=dict(app=SOURCE_SA), ports=[dict(name="http", port=80, targetPort="http")]))
    for name in IMAGES:
        yield deployment(name)


def validate(lock):
    require(set(lock) == {"version", "server", "context", "namespaces", "revision", "registry", "run", "targets"}
            and type(lock["version"]) is int and lock["version"] == 1, "lock schema")
    require(re.fullmatch(r"https://[a-z0-9.-]+\.azmk8s\.io(?::443)?", lock["server"]), "AKS server")
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,124}", lock["context"]), "context")
    require(re.fullmatch(r"[a-f0-9]{40}", lock["revision"]) and lock["revision"] != "0"*40, "revision")
    require(re.fullmatch(r"[a-z0-9][a-z0-9-]{3,49}\.azurecr\.io", lock["registry"]), "registry")
    require(re.fullmatch(TOKEN, lock["run"]), "run")
    targets = lock["targets"]
    require(type(targets) is dict and targets and set(targets) <= TARGETS.keys(), "targets")
    ids = lock["namespaces"]
    require(set(ids) == {"kube-system", OPS, SYSTEM} | {TARGETS[c][0] for c in targets}, "namespace set")
    uids = list(ids.values())
    for name, row in targets.items():
        keys = {"digest", "configUID", "deploymentUID", "specSHA256"}
        if name == "controller":
            keys.update({"planUID", "planSHA256"})
            uids.append(row["planUID"])
            require(re.fullmatch(SHA, row["planSHA256"]), "plan")
        require(set(row) == keys, "target schema")
        for value in (row["digest"], row["specSHA256"]):
            require(re.fullmatch(SHA, value) and value != "0"*64, "digest")
        if name in FIXED:
            require(row["digest"] == FIXED[name], "fixed digest")
        uids.extend([row["configUID"], row["deploymentUID"]])
    require(all(re.fullmatch(UID, uid) and uid.replace("-", "") != "0"*32 for uid in uids)
            and len(uids) == len(set(uids)), "UID")
    return lock


def image(lock, channel):
    return lock["registry"] + "/" + TARGETS[channel][4] + "@sha256:" + lock["targets"][channel]["digest"]


def intent(lock, channel):
    return dict(image=image(lock, channel), revision=lock["revision"], run=lock["run"], channel=channel)


def guard(lock, channel):
    name = identity(channel)
    uid = lock["targets"][channel]["configUID"]
    user = "system:serviceaccount:" + OPS + ":" + name
    # Deny create-via-apply as well as an update to a namesake replacement.
    expressions = [
        "request.operation == 'UPDATE' && oldObject != null && oldObject.metadata.uid == '" + uid + "'",
        "request.namespace == '" + SYSTEM + "' && request.name == '" + pin(channel) + "'",
        "oldObject.metadata.labels['" + LABEL + "'] == '" + channel + "' && object.metadata.labels['" + LABEL + "'] == '" + channel + "'",
        "(!has(object.binaryData) || size(object.binaryData) == 0) && has(object.data) && size(object.data) == 4",
        "(!has(object.metadata.ownerReferences) || size(object.metadata.ownerReferences) == 0)",
    ] + ["object.data['" + k + "'] == '" + v + "'" for k, v in intent(lock, channel).items()]
    spec = dict(failurePolicy="Fail",
        matchConstraints={"resourceRules": [dict(apiGroups=[""], apiVersions=["v1"], resources=["configmaps"],
                                                operations=["CREATE", "UPDATE"], scope="Namespaced")]},
        matchConditions=[dict(name="only-authorized-applier", expression="request.userInfo.username == '" + user + "'")],
        validations=[dict(expression=e, message="TRG protected GitOps pin") for e in expressions])
    return [obj(ADMISSION, "ValidatingAdmissionPolicy", name, None, spec=spec),
            obj(ADMISSION, "ValidatingAdmissionPolicyBinding", name, None,
                spec=dict(policyName=name, validationActions=["Deny"]))]


def declarations(lock, channel):
    name = identity(channel)
    # Unignore only this leaf directory, after allowing traversal through parents.
    base = PATH + channel
    ignore = "/*\n"
    parents = ""
    for section in base.split("/"):
        parents += "/" + section
        ignore += "!" + parents + "/\n" + parents + "/*\n"
    ignore += "!" + parents + "/kustomization.yaml\n!" + parents + "/pin.yaml\n"
    git = obj(SRC + "/v1", "GitRepository", name,
        spec=dict(interval="24h", timeout="60s", suspend=True, url=REPO, ignore=ignore,
                  ref=dict(branch=BRANCH, commit=lock["revision"])))
    subs = dict(TRG_REGISTRY=lock["registry"], TRG_REVISION=lock["revision"], TRG_RUN=lock["run"])
    ks = obj(KUS + "/v1", "Kustomization", name,
        spec=dict(interval="24h", timeout="45s", suspend=True, path="./" + base, prune=False, wait=False,
                  force=False, deletionPolicy="Orphan", serviceAccountName=name, targetNamespace=SYSTEM,
                  sourceRef=dict(kind="GitRepository", name=name), postBuild=dict(substitute=subs)))
    for row in (git, ks):
        row["metadata"].update(labels={LABEL: channel}, annotations={REQUEST: "initial"})
    return git, ks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="step", required=True)
    first = sub.add_parser("bootstrap")
    first.add_argument("--release", required=True)
    first.add_argument("--channels", required=True, choices=["controller", "green", "controller,green"])
    second = sub.add_parser("pins")
    second.add_argument("--lock", required=True)
    for command in (first, second):
        command.add_argument("out", type=Path)
    args = parser.parse_args()
    if args.step == "bootstrap":
        doc = crds(Path(args.release).read_bytes())
        args.out.mkdir(mode=0o700)
        (args.out/"00-crds.yaml").write_text(doc, encoding="utf-8")
        write(args.out/"10-bootstrap.json", items(resources(args.channels.split(","))))
    else:
        lock = validate(read(args.lock))
        args.out.mkdir(mode=0o700)
        write(args.out/"20-proof.json", items(r for c in lock["targets"] for r in guard(lock, c)))
        write(args.out/"30-suspended.json", items(r for c in lock["targets"] for r in declarations(lock, c)))
        print(sha(lock))


if __name__ == "__main__":
    try:
        main()
    except (TypeError, KeyError, ValueError, OSError):
        sys.exit("invalid input or inaccessible output")
