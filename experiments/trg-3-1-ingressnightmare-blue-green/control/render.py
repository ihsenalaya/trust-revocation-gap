# SPDX-License-Identifier: Apache-2.0
"""Pure rendering for the decision publisher and validation hook. No API access."""
import base64
import re

NS = "trg31-bg"
SYS = "trg31-bg-system"
ATA = "artifacttrustassessments"
TRUST = "trust.trustgap.io"
RBAC = "rbac.authorization.k8s.io"
BLUE = "registry.k8s.io/ingress-nginx/controller@sha256:14b086caae811a1cb3cae9b6c316042c157c6bbde046f1fc7a5297012a2c92bb"
GREEN = "registry.k8s.io/ingress-nginx/controller@sha256:5c2a1b6c03c4d18ecf14685d21a32bf6763a022f6f8cc07e9578f6cd5eca6180"
GATE = "/run/trg31-gates"
LOOKUP = ["blue", "green"]
PUBLISHED = [f"trg31-{kind}-{side}" for side in LOOKUP for kind in ("anchor", "decision")]


def _config(c):
    if (c["arm"] not in ("R", "E") or c["blue"] != BLUE or c["green"] != GREEN
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,126}", c["run"])):
        raise ValueError("unexpected deployment scope")
    for field in ("control", "agent", "bench"):
        if not re.fullmatch(r"[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}", c[field]):
            raise ValueError("required image digest")
    if len({c[k].split("@")[1] for k in ("control", "agent", "bench", "blue", "green")}) != 5:
        raise ValueError("ambiguous roles")
    pub = base64.b64decode(c["key"], validate=True)
    ca = base64.b64decode(c["guard_ca"], validate=True)
    if len(pub) != 32 or not ca:
        raise ValueError("public key or CA")
    return dict(TRG_BG_NAMESPACE=NS, TRG_BG_RUN=c["run"], TRG_BG_BACKEND=c["arm"],
                TRG_BG_BLUE=BLUE, TRG_BG_GREEN=GREEN, TRG_BG_PUBLIC_KEY=c["key"],
                TRG31_BENCH_IMAGE=c["bench"], TRG31_GATE_IMAGE=c["control"])


def _secure():
    return dict(runAsNonRoot=True, runAsUser=10001, runAsGroup=10001, readOnlyRootFilesystem=True,
                allowPrivilegeEscalation=False, capabilities=dict(drop=["ALL"]),
                seccompProfile=dict(type="RuntimeDefault"))


def gate(config):
    """Blue only. The Pod must separately declare a hostPath volume named gate."""
    image = _config(config)["TRG31_GATE_IMAGE"]
    return dict(name="trg31-gate", image=image, imagePullPolicy="Never", args=["gate"],
                securityContext=_secure(),
                env=[dict(name="POD_UID", valueFrom=dict(fieldRef=dict(fieldPath="metadata.uid")))],
                volumeMounts=[dict(name="gate", mountPath=GATE, readOnly=True)],
                resources=dict(requests=dict(cpu="5m", memory="16Mi"), limits=dict(cpu="200m", memory="64Mi")))


def _obj(api, kind, ns, name, **fields):
    metadata = dict(name=name)
    if ns:
        metadata.update(namespace=ns)
    return dict(apiVersion=api, kind=kind, metadata=metadata, **fields)


def _rule(api, resource, verbs, names=None):
    item = dict(apiGroups=[api], resources=[resource], verbs=verbs.split())
    if names:
        item["resourceNames"] = list(names)
    return item


def render(config):
    """Namespaces and Secret guard-tls must already exist. Install VWC last."""
    env = _config(config)
    result = []
    for name in ("guard", "controller"):
        guard = name == "guard"
        deps = LOOKUP + ["proxy", "backend"] if guard else LOOKUP
        rules = [_rule(TRUST, ATA, "get", LOOKUP),
                 _rule("apps", "deployments", "get", deps),
                 _rule("", "services", "get", ["blue-validation", "green-validation"]),
                 _rule("", "configmaps", "get", ["trg31-rule"] + PUBLISHED)]
        if guard:
            rules.append(_rule("apps", "replicasets", "get"))
        else:
            rules.extend([_rule(TRUST, ATA + "/status", "update", LOOKUP),
                          _rule("", "configmaps", "update", PUBLISHED),
                          _rule("", "configmaps", "create")])
        rname = "trg31-" + name
        result.extend([
            _obj("v1", "ServiceAccount", SYS, name, automountServiceAccountToken=False),
            _obj(RBAC + "/v1", "Role", NS, rname, rules=rules),
            _obj(RBAC + "/v1", "RoleBinding", NS, rname,
                 roleRef=dict(apiGroup=RBAC, kind="Role", name=rname),
                 subjects=[dict(kind="ServiceAccount", name=name, namespace=SYS)])])
        labels = {"app.kubernetes.io/part-of": NS, "app.kubernetes.io/name": name}
        ctl = dict(name=name, image=config["control"], imagePullPolicy="Never",
                   command=["/trg-bg"], args=["webhook" if guard else "controller"],
                   securityContext=_secure(), env=[dict(name=k, value=v) for k, v in env.items()],
                   resources=dict(requests=dict(cpu="20m", memory="32Mi"),
                                  limits=dict(cpu="500m", memory="128Mi")))
        spec = dict(serviceAccountName=name, automountServiceAccountToken=True,
                    securityContext=dict(runAsNonRoot=True, seccompProfile=dict(type="RuntimeDefault")),
                    containers=[ctl])
        if guard:
            ctl.update(ports=[dict(name="https", containerPort=8443)],
                       volumeMounts=[dict(name="tls", mountPath="/tls", readOnly=True)],
                       readinessProbe=dict(tcpSocket=dict(port=8443), periodSeconds=2))
            spec["securityContext"]["fsGroup"] = 10001
            spec["volumes"] = [dict(name="tls", secret=dict(secretName="guard-tls", defaultMode=0o440))]
            result.append(_obj("v1", "Service", SYS, name,
                               spec=dict(selector=labels, type="ClusterIP",
                                         ports=[dict(name="https", port=443, targetPort=8443)])))
        result.append(_obj("apps/v1", "Deployment", SYS, name, spec=dict(
            replicas=1, strategy=dict(type="Recreate"), selector=dict(matchLabels=labels),
            template=dict(metadata=dict(labels=labels), spec=spec))))
    webhook = dict(name="guard.trg31.io", admissionReviewVersions=["v1"], sideEffects="None",
                   timeoutSeconds=4, failurePolicy="Fail", matchPolicy="Equivalent",
                   namespaceSelector=dict(matchLabels={"kubernetes.io/metadata.name": NS}),
                   clientConfig=dict(caBundle=config["guard_ca"], service=dict(
                       name="guard", namespace=SYS, port=443, path="/validate")),
                   rules=[dict(apiGroups=[""], apiVersions=["v1"], scope="Namespaced",
                               operations=["CREATE", "UPDATE"], resources=["pods", "pods/ephemeralcontainers"])])
    result.append(_obj("admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration",
                       None, "trg31-bg-guard", webhooks=[webhook]))
    return result
