# SPDX-License-Identifier: Apache-2.0
"""Render one explicitly commissioned batch in ACR. No cluster or Blob calls.

Example build command (all three arguments required):
  python3 -I -B hc/package.py --first "$HC_FIRST" --last "$HC_LAST" \
      --previous-sha256 "$HC_PREVIOUS_SHA256"

The SHA-256 binds this artifact to a previous result, not a result to reuse.
Only the runtime checks both copies, freshness and rank-1 retry eligibility.
This file never authorizes or schedules an attempt.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, "/p5")
import arm
import images
import plan
from src import p5, p5_live

OUT = Path("/release/experiments/trg-3-1-aks/hc")
CAMPAIGN = "trg31-hc"
SINK = "trg-q1"
ACCOUNT = "q1-collector"
RBAC = "rbac.authorization.k8s.io"
GROUP = "trust.trustgap.io"
NETWORK = "networking.k8s.io/v1"
PIN = "e5333086be9cd9c85f3dfdd6cd43c23b279e103ee5fdc0115d540d0ff7f48664"
REGISTRY = "$" + "{REGISTRY}"
HOST = "p5-render.invalid"
TARGETS = {"PeriodicUniform": "trg31-hc-u", "Adaptive": "trg31-hc-a"}
RANK = "trg31.io/rank"
OCI_RECEIPT = "sha256:65a16f49f60735302d70b37f80020877946308a7ebf062df7073599c9a38655c"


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
    # Preserve the P5 qualification Role per namespace. The only binding
    # is the pre-existing collector account, never the inert workloads.
    # Each Flux reconciliation REPLACES the same Role's list of writable
    # statuses. Names from old and future batches are never accumulated.
    # Kubernetes cannot restrict POST by resourceNames. The adapter requires
    # a named NotFound before each immutable, rank-specific ConfigMap POST.
    need(12 <= len(names) <= 36 and len(names) == len(set(names)), "status count")
    role = item(RBAC + "/v1", "Role", ns, "hc-observer", rules=[
        grant("", "pods", "list"),
        grant("apps", "replicasets", "list"),
        grant("apps", "deployments", "get list watch"),
        grant("", "configmaps", "get list watch create"),
        grant("", "events", "create patch"),
        grant(GROUP, "artifacttrustassessments", "get list watch"),
        grant(GROUP, "artifacttrustassessments/status", "get update", names),
    ])
    binding = item(RBAC + "/v1", "RoleBinding", ns, "hc-observer",
                   roleRef=dict(apiGroup=RBAC, kind="Role", name="hc-observer"),
                   subjects=[dict(kind="ServiceAccount", namespace=SINK, name=ACCOUNT)])
    return role, binding


def render_rank(rank, strategy, ns, pair, variants):
    tag = f"r{rank:02d}"

    def generate(host):
        refs = [host + "/trg/p5@" + v["manifest"] for v in variants]
        cfg, deps, atas = arm.manifests(rank, ns, CAMPAIGN, refs, pair, strategy, 18773, "")
        # Independently recover the unmodified slot-level manifests. Neither a
        # rank label nor an ATA name is allowed to change a workload selector.
        _, old_deps, old_atas = p5_live.manifests(ns, CAMPAIGN, refs, pair, strategy, 18773, "")
        need(encode(deps) == encode(old_deps), "deployment drift")
        cm = cfg["metadata"]
        need(cm["namespace"] == ns and cm["name"] == "trustgap-controlled-evidence-" + tag
             and cm["labels"][RANK] == tag and cfg["immutable"] is True, "config identity")
        for slot, old in zip(p5.SLOTS, old_atas, strict=True):
            labels = {p5_live.LABEL: CAMPAIGN, p5_live.APP: slot, RANK: tag}
            old["metadata"] = dict(namespace=ns, name="p5-" + tag + "-" + slot, labels=labels)
        need(encode(atas) == encode(old_atas), "assessment drift")
        return deps, atas

    deps, atas = generate(HOST)
    ceiling = {120: 9, 180: 6}[pair["budget_cpm"]]
    tau = ceiling if strategy == "Adaptive" else {120: 6, 180: 4}[pair["budget_cpm"]]
    for slot, version, dep, ata in zip(p5.SLOTS, variants, deps, atas, strict=True):
        name = "p5-" + slot
        labels = {p5_live.LABEL: CAMPAIGN, p5_live.APP: slot}
        need(dep["metadata"] == dict(namespace=ns, name=name, labels=labels)
             and ata["kind"] == "ArtifactTrustAssessment" and ata["apiVersion"] == p5_live.ATA
             and "status" not in ata and dep["kind"] == "Deployment", "slot identity")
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
             and spec["stalenessBudget"] == f"{tau}s"
             and spec["sources"] == [dict(type="ControlledEvidence", degradedCeiling=f"{ceiling}s",
                                          untrustedCeiling="120s")]
             and spec["enforcementPolicy"] == dict(onRevoked="audit", onDegraded="audit",
                                                  onUntrusted="audit"), "native audit")
        suffix = "/trg/p5@" + version["manifest"]
        need(c["image"] == spec["artifactRef"] == HOST + suffix, "image binding")
        c["image"] = spec["artifactRef"] = REGISTRY + suffix
    sentinel = "check.azurecr.io"
    check = encode([deps, atas]).decode()
    need(check.count(REGISTRY) == 24 and HOST not in check
         and check.replace(REGISTRY, sentinel).encode() == encode(generate(sentinel)), "round trip")
    return deps, atas


def lab(strategy, ns, pairs, variants):
    account = item("v1", "ServiceAccount", ns, "workload", automountServiceAccountToken=False)
    deny = item(NETWORK, "NetworkPolicy", ns, "hc-deny",
                spec=dict(podSelector=dict(matchLabels={p5_live.LABEL: CAMPAIGN}),
                          policyTypes=["Ingress", "Egress"], ingress=[], egress=[]))
    deps, atas = None, []
    for rank, pair in pairs.items():
        current, assessments = render_rank(rank, strategy, ns, pair, variants)
        if deps is None:
            deps = current
        need(encode(current) == encode(deps), "workload reuse")
        atas.extend(assessments)
    names = [obj["metadata"]["name"] for obj in atas]
    need(len(names) == len(set(names)) == 12 * len(pairs), "rank collision")
    return [account, deny], [*access(ns, names), *deps, *atas]


def collector(batch, first, last, previous):
    name = "hc-" + batch
    blob = Path("first/objects.yaml").read_bytes()
    need(sha(blob) == PIN, "Q1 template")
    objects = [json.loads(chunk) for chunk in blob.split(b"\n---\n")]
    pod, = [d for d in objects if d["kind"] == "Pod" and d["metadata"]["name"] == ACCOUNT]
    net, = [d for d in objects if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "q1-sink"]
    labels = {"hc-role": "collector", "trg31.io/batch": batch}
    pod["metadata"] = dict(namespace=SINK, name=name, labels=labels)
    net["metadata"] = dict(namespace=SINK, name=name)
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
    # An additional relative ceiling. The absolute UTC bound supplied by
    # the supervisor and the independent watchdog can only shorten it.
    spec["activeDeadlineSeconds"] = 1920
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
    c["volumeMounts"] = [token, dict(claim, subPath=name+"-only")]
    c["command"] = ["python3", "-I", "-B", "/p5/run.py"]
    c["image"] = "$" + "{P5_IMAGE}"
    c["env"].append(dict(name="REGISTRY", value=REGISTRY))
    env = {e["name"]: e for e in c["env"]}
    need(env["ROLE"]["value"] == "collector" and env["POD_UID"]["valueFrom"]["fieldRef"]["fieldPath"]
         == "metadata.uid" and len(env) == len(c["env"]) == 9, "environment")
    for key in ("TRG_PRIMARY", "TRG_SECONDARY", "TRG_PRIMARY_CLIENT_ID", "TRG_SECONDARY_CLIENT_ID",
                "AZURE_TENANT_ID", "REVISION", "REGISTRY"):
        need(env[key]["value"] == "$" + "{" + key + "}", "input placeholder")
    values = dict(HC_FIRST=str(first), HC_LAST=str(last), HC_PREVIOUS_SHA256=previous,
                  HC_UNTIL="$" + "{HC_UNTIL}")
    need(not set(env).intersection(values), "duplicate input")
    c["env"].extend(dict(name=k, value=v) for k, v in values.items())
    return [net, pod]


def select(first, last, previous):
    need(1 <= first <= last <= 60 and last-first < 3, "batch bounds")
    need(re.fullmatch("[a-f0-9]{64}", previous) and previous != "0"*64, "previous receipt")
    retry = previous if first == 1 else None
    selected = plan.batch(first, last, retry_sha256=retry)
    pairs = dict(zip(range(first, last+1), selected, strict=True))
    reference = p5.plan(accelerated=True)
    for rank, pair in pairs.items():
        need(pair == reference[rank-1] == arm.main_pair(pair["pair_id"])
             and pair["budget_cpm"] in (120, 180)
             and sorted(pair["order"]) == sorted(TARGETS), "rank identity")
        duration, events = p5_live.schedule(pair, False, False)
        need(duration == pair["duration_s"] == 72 and 0 <= pair["warmup_ms"] < 4000
             and len(events) == 12 and encode(events) == encode(pair["events"])
             and {event["slot"] for event in events} == set(p5.SLOTS)
             and all(10000 <= event["offset_ms"] < 28000
                     and event["criticality"] == p5.SLOTS[event["slot"]]
                     and event["event_id"] == pair["pair_id"] + "-" + event["slot"]
                     for event in events), "native stimuli")
    return pairs


def parts(pairs, batch, previous):
    payload = Path("/payload")
    need(images.verify(payload)["receipt_sha256"] == OCI_RECEIPT, "P5 OCI identity")
    variants = list(images.variants())
    need(arm.TARGETS == TARGETS and list(p5.SLOTS) == [v["slot"] for v in variants]
         and variants == json.loads((payload / "receipt.json").read_bytes())["variants"], "slots")
    for field in ("manifest", "config"):
        need(len({v[field] for v in variants}) == 12 and
             all(re.fullmatch("sha256:[a-f0-9]{64}", v[field]) for v in variants), "image pins")
    groups = {}
    for strategy, ns in TARGETS.items():
        accounts, bench = lab(strategy, ns, pairs, variants)
        groups[ns + "/accounts"] = accounts
        groups[ns + "/bench/" + batch] = bench
    groups[SINK + "/" + batch] = collector(batch, min(pairs), max(pairs), previous)
    return groups


def write(groups, batch, pairs, previous):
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
    need(len(groups) == 5 and len(files) == 39 + 24*len(pairs), "bundle count")
    OUT.mkdir(parents=True)
    for name, raw in files.items():
        target = OUT / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as f:
            f.write(raw)
    pins = {k: sha((OUT / k).read_bytes()) for k in files}
    need(all(pins[k] == sha(raw) for k, raw in files.items()), "bundle readback")
    manifest = [dict(rank=k, pair=p["pair_id"], strategy_order=p["order"],
                     attempts=["hc"+("a" if a == "Adaptive" else "u")+f"{k:02d}" for a in p["order"]],
                     duration_s=p["duration_s"], warmup_ms=p["warmup_ms"], pair_sha256=sha(encode(p)))
                for k, p in pairs.items()]
    print("HC_BUNDLE", json.dumps(dict(objects=len(files)-len(groups), directories=list(groups),
          spec=sha(encode(pins)), batch=batch, first=min(pairs), last=max(pairs),
          previous_sha256=previous, pairs=manifest), sort_keys=True, separators=(",", ":")))


def number(arg):
    if not re.fullmatch(r"[1-9][0-9]?", arg):
        raise argparse.ArgumentTypeError("canonical positive rank")
    return int(arg)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--first", required=True, type=number)
    parser.add_argument("--last", required=True, type=number)
    parser.add_argument("--previous-sha256", required=True)
    args = parser.parse_args()
    selected = select(args.first, args.last, args.previous_sha256)
    batch = f"r{args.first:02d}-r{args.last:02d}"
    write(parts(selected, batch, args.previous_sha256), batch, selected, args.previous_sha256)
