"""ACR source bundle for the namespaced A-t0 TCP pilot. No API calls."""
import ast
import base64
import copy
import hashlib
import json
from pathlib import Path

OUT = Path("/release/experiments/trg-3-1-aks/ap202")
SINK, LAB = "trg-q1", "trg31-ap202"
TARGET, KEY = "ar-target", "ar-role"
SOURCE = "trustgap-controlled-evidence"
GROUP = "trust.trustgap.io"
IMAGE = "mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
RBAC = "rbac.authorization.k8s.io"
NP = "networking.k8s.io"
READ = ["get", "list", "watch"]


def require(condition, label):
    if not condition:
        raise ValueError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


raw = Path("first/objects.yaml").read_bytes()
require(sha(raw) == "e5333086be9cd9c85f3dfdd6cd43c23b279e103ee5fdc0115d540d0ff7f48664", "Q1 source drift")
original = [json.loads(d) for d in raw.split(b"\n---\n")]


def prior(kind, name):
    item, = [d for d in original if d["kind"] == kind and d["metadata"]["name"] == name]
    return copy.deepcopy(item)


def item(version, kind, ns, name, **fields):
    return dict(apiVersion=version, kind=kind, metadata=dict(namespace=ns, name=name), **fields)


def labels(role):
    return {KEY: role}


def select(role):
    return dict(matchLabels=labels(role))


def peer(ns, *roles):
    # Namespace AND Pod on one peer. Two separate peers would be disjunctive.
    return dict(namespaceSelector=dict(matchLabels={"kubernetes.io/metadata.name": ns}),
                podSelector=dict(matchExpressions=[dict(key=KEY, operator="In", values=list(roles))]))


def link(direction, port, remote):
    return {direction: [remote], "ports": [dict(port=port, protocol="TCP")]}


def pod_policy(role, *counterparts):
    dns = prior("NetworkPolicy", "q1-client")["spec"]["egress"][0]
    opposite = peer(LAB, *counterparts)
    return item(NP + "/v1", "NetworkPolicy", LAB, "ar-" + role,
                spec=dict(podSelector=select(role), policyTypes=["Ingress", "Egress"],
                          ingress=[link("from", 8080, opposite)],
                          egress=[dns, link("to", 8079, peer(SINK, "collector")),
                                  link("to", 8080, opposite)]))


def sink_policy():
    net = prior("NetworkPolicy", "q1-sink")
    net["metadata"]["name"] = "ar-sink"
    net["spec"]["podSelector"] = select("collector")
    net["spec"]["ingress"] = [link("from", 8079, peer(LAB, "client", "witness", "target"))]
    return net


def grant(group, resources, verbs, name=None):
    rule = dict(apiGroups=[group], resources=resources, verbs=verbs)
    if name:
        rule["resourceNames"] = [name]
    return rule


def access():
    role = item(RBAC + "/v1", "Role", LAB, "ar-measure", rules=[
        grant("", ["pods", "configmaps"], READ),
        grant("apps", ["deployments", "replicasets"], READ),
        grant(GROUP, ["artifacttrustassessments"], READ),
        grant(NP, ["networkpolicies"], READ + ["create"]),
        grant("", ["pods"], ["patch"]),
        grant(GROUP, ["artifacttrustassessments/status"], ["get", "update"], TARGET),
        grant("", ["events"], ["create", "patch"]),
        grant("", ["configmaps"], ["update"], SOURCE),
    ])
    binding = item(RBAC + "/v1", "RoleBinding", LAB, "ar-measure",
                   roleRef=dict(apiGroup=RBAC, kind="Role", name="ar-measure"),
                   subjects=[dict(kind="ServiceAccount", namespace=SINK, name="q1-collector")])
    return role, binding


def assessment():
    return item(GROUP + "/v1alpha1", "ArtifactTrustAssessment", LAB, TARGET,
                spec=dict(artifactRef=IMAGE, workload=dict(kind="Deployment", name=TARGET, namespace=LAB),
                          criticality="High", schedulingStrategy="PeriodicUniform", stalenessBudget="1s",
                          sources=[dict(type="ControlledEvidence", degradedCeiling="12s", untrustedCeiling="24s")],
                          enforcementPolicy=dict(onRevoked="quarantine", onDegraded="quarantine",
                                                 onUntrusted="quarantine")))


def evidence():
    cm = prior("ConfigMap", SOURCE)
    require(cm["metadata"]["annotations"]["kustomize.toolkit.fluxcd.io/ssa"] == "IfNotPresent", "SSA")
    cm["metadata"]["namespace"] = LAB
    cm["data"] = dict(phase="ap202")
    return cm


def code_maps():
    common = {f: Path("ap202", f).read_bytes() for f in ("run.py", "subject.py", "tcp.py")}
    dual = Path("first/spool/dual.py").read_bytes()
    require(dual.count(b'startswith("q1/")') == 1, "dual guard drift")
    collector = {**common, "decisions.py": Path("ap202/decisions.py").read_bytes(), "assess.py": Path("ap202/assess.py").read_bytes(),
                 "dual.py": dual.replace(b'startswith("q1/")', b'startswith("ap202/")')}
    for name, source in collector.items():
        require(source.strip(), "empty module " + name)
        ast.parse(source, filename=name)
    maps, pins = {}, {}
    for ns, bundle in ((SINK, collector), (LAB, common)):
        # Preserve source bytes through YAML, postBuild substitution and projection.
        content = {name: base64.b64encode(b).decode("ascii") for name, b in bundle.items()}
        maps[ns] = item("v1", "ConfigMap", ns, "ar-code", immutable=True, binaryData=content)
        require(len(encode(maps[ns])) < 1024**2, "oversize source bundle")
        pins[ns] = {name: sha(b) for name, b in bundle.items()}
    return maps, pins


def launch(pins):
    program = ("import hashlib,pathlib,runpy; h=" + repr(pins) +
               "; all(hashlib.sha256(pathlib.Path('/code',p).read_bytes()).hexdigest()==v "
               "for p,v in h.items()) or __import__('sys').exit(71); "
               "runpy.run_path('/code/run.py',run_name='__main__')")
    ast.parse(program)
    return program


def workload(role, pins):
    sink = role == "collector"
    ns = SINK if sink else LAB
    pod = prior("Pod", "q1-" + role)
    pod["metadata"] = dict(name="ar-" + role, namespace=ns, labels=labels(role))
    spec = pod["spec"]
    c, = spec["containers"]
    require(c["name"] == "measure" and c["env"][0] == dict(name="ROLE", value=role), "entrypoint")
    require(spec["automountServiceAccountToken"] is sink, "token")
    require(spec["volumes"][0] == dict(name="code", configMap=dict(name="q1-code")), "code mount")
    spec["volumes"][0]["configMap"]["name"] = "ar-code"
    spec["affinity"] = json.loads(json.dumps(spec["affinity"]).replace("trg-role", KEY))
    c["command"][-1] = launch(pins[ns])
    if sink:
        require(spec["serviceAccountName"] == "q1-collector" and
                spec["volumes"][-1]["persistentVolumeClaim"]["claimName"] == "q1-evidence" and
                c["volumeMounts"][-1]["mountPath"] == "/evidence" and
                c["image"] == "$" + "{TRG_DECISION_IMAGE}", "collector inputs")
        c["volumeMounts"][-1]["subPath"] = "ar-only"
        spec["securityContext"]["fsGroupChangePolicy"] = "OnRootMismatch"
        term, = spec["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
        require(term["labelSelector"] == peer(LAB, "client")["podSelector"], "collector affinity")
        term["namespaces"] = [LAB]
        return pod
    require(len(spec["volumes"]) == 1 and c["image"] == IMAGE and
            {x["name"] for x in c["env"]} == {"ROLE", "POD_UID"}, "producer isolation")
    spec["serviceAccountName"] = "ar-producer"
    if role != "target":
        return pod
    # A Deployment can only use Always. The launcher admits at most one producer
    # session per identity and the completed target must stay passive.
    spec["restartPolicy"] = "Always"
    del spec["activeDeadlineSeconds"]
    return item("apps/v1", "Deployment", LAB, TARGET,
                spec=dict(replicas=1, strategy=dict(type="Recreate"), selector=select(role),
                          template=dict(metadata=dict(labels=labels(role)), spec=spec)))


def parts():
    code, pins = code_maps()
    account = item("v1", "ServiceAccount", LAB, "ar-producer", automountServiceAccountToken=False)
    service = prior("Service", "q1-log")
    service["metadata"]["name"] = "ar-log"
    service["spec"]["selector"] = labels("collector")
    sink = [code[SINK], service, sink_policy(), workload("collector", pins)]
    lab = [code[LAB], evidence(), *access(), pod_policy("client", "target", "witness"),
           pod_policy("witness", "client"), workload("target", pins),
           workload("client", pins), workload("witness", pins), assessment()]
    # The target is a peer only. Selecting it here would change the semantics
    # of A's additive NetworkPolicy. The target initially has unrestricted egress.
    # Its upload exception must only be created after the observation window.
    require([d["spec"]["podSelector"] for d in lab if d["kind"] == "NetworkPolicy"]
            == [select("client"), select("witness")], "policy overlap")
    return {LAB + "/accounts": [account], LAB: lab, SINK: sink}, pins


def write(groups, pins):
    artifact = {}
    for subdir, objects in groups.items():
        resources = []
        for obj in objects:
            meta = obj["metadata"]
            require(meta["namespace"] == subdir.split("/")[0], "namespace")
            name = obj["kind"].lower() + "-" + meta["name"] + ".yaml"
            require(name not in resources, "duplicate resource")
            resources.append(name)
            artifact[subdir + "/" + name] = encode(obj)
        # Keep namespaces explicit on each object. In particular do not rewrite
        # the RoleBinding subject in trg-q1 to the measurement namespace.
        k = dict(apiVersion="kustomize.config.k8s.io/v1beta1", kind="Kustomization", resources=resources)
        artifact[subdir + "/kustomization.yaml"] = encode(k)
    OUT.mkdir(parents=True)
    for name, raw in artifact.items():
        dst = OUT / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        with dst.open("xb") as f:
            f.write(raw)
    report = dict(scope="ap202", objects=sum(map(len, groups.values())), sha=pins[SINK],
                  spec=sha(encode({name: sha(data) for name, data in artifact.items()})))
    print("Q1_BUNDLE", json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    write(*parts())
