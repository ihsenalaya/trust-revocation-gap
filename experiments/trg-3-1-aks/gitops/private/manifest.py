#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Rendu d'un lot autonome. Aucune écriture Kubernetes ni appel ARM."""
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit as a

RB = "rbac.authorization.k8s.io"
CODE = Path(__file__).resolve().with_name("audit.py")


def source():
    return CODE.read_bytes()


def load(config, pin):
    raw = Path(config).read_bytes()
    a.need(len(raw) < 8192 and a.pin(pin) and a.sha(raw) == pin, "config")
    cfg = a.validate(a.parse(raw))
    a.need(a.sha(source()) == cfg["code_sha256"], "config")
    return cfg


def name(cfg):
    return "trg-ro-" + cfg["session"]


def build(cfg):
    a.validate(cfg)
    code = source()
    a.need(a.sha(code) == cfg["code_sha256"], "config")
    job = name(cfg)
    labels = {"trg.audit/session": cfg["session"], "trg.audit/course": "inventory"}
    annotations = {"trg.audit/config-sha256": a.sha(a.pack(cfg)), "trg.audit/revision": cfg["revision"]}

    def obj(kind, ns=a.NS, api="v1", **fields):
        metadata = dict(name=job, labels=dict(labels), annotations=dict(annotations))
        if ns:
            metadata["namespace"] = ns
        return dict(apiVersion=api, kind=kind, metadata=metadata, **fields)

    setup = [obj("ConfigMap", immutable=True, data={"audit.py": code.decode("utf-8")}),
             obj("ServiceAccount", automountServiceAccountToken=False)]
    cluster = [dict(apiGroups=[""], resources=["namespaces"], resourceNames=[a.SYSTEM, a.NS], verbs=["get"]),
               dict(apiGroups=[""], resources=["nodes"], verbs=["list"]),
               dict(nonResourceURLs=["/version"], verbs=["get"])]
    local = [dict(apiGroups=["" if k == "services" else "apps"], resources=[k], resourceNames=list(v),
                  verbs=["get"]) for k,v in a.SLOTS.items()]
    for prefix, ns, rules in [("Cluster", None, cluster), ("", a.SYSTEM, local)]:
        setup.append(obj(prefix+"Role", ns, RB+"/v1", rules=rules))
        setup.append(obj(prefix+"RoleBinding", ns, RB+"/v1",
                         roleRef=dict(apiGroup=RB, kind=prefix+"Role", name=job),
                         subjects=[dict(kind="ServiceAccount", name=job, namespace=a.NS)]))
    egress = dict(to=[{"ipBlock":{"cidr": ip+"/32"}} for ip in (a.SERVICE, cfg["api_private"])],
                  ports=[dict(protocol="TCP", port=443)])
    setup.append(obj("NetworkPolicy", a.NS, "networking.k8s.io/v1",
                     spec=dict(podSelector=dict(matchLabels=labels), ingress=[], egress=[egress],
                               policyTypes=["Ingress","Egress"])))
    audience = [dict(serviceAccountToken=dict(path="token", expirationSeconds=600)),
                dict(configMap=dict(name="kube-root-ca.crt", items=[dict(key="ca.crt", path="ca.crt")]))]
    volumes = [dict(name="source", configMap=dict(name=job, defaultMode=0o444)),
               dict(name="api", projected=dict(sources=audience, defaultMode=0o440))]
    # Hash the actual bytes and execute the same in-memory buffer, not a second file read.
    script = ("import hashlib,sys; b=open('/source/audit.py','rb').read(131073); "
              "hashlib.sha256(b).hexdigest()=='" + cfg["code_sha256"] + "' or sys.exit(2); "
              "exec(compile(b,'audit.py','exec'))")
    box = dict(name="inventory", image=a.IMAGE, imagePullPolicy="IfNotPresent",
               command=["python3", "-I", "-B", "-S", "-c", script],
               terminationMessagePath="/dev/termination-log", terminationMessagePolicy="File",
               env=[dict(name="TRG_CONFIG", value=a.pack(cfg).decode()),
                    dict(name="POD_UID", valueFrom=dict(fieldRef=dict(apiVersion="v1", fieldPath="metadata.uid")))],
               resources=dict(requests={"cpu":"30m","memory":"32Mi","ephemeral-storage":"1Mi"},
                              limits={"cpu":"300m","memory":"96Mi","ephemeral-storage":"8Mi"}),
               securityContext=dict(readOnlyRootFilesystem=True, allowPrivilegeEscalation=False,
                                    privileged=False, capabilities=dict(drop=["ALL"])),
               volumeMounts=[dict(name=v["name"], mountPath="/"+v["name"], readOnly=True) for v in volumes])
    spec = dict(containers=[box], volumes=volumes, serviceAccountName=job, automountServiceAccountToken=False,
                enableServiceLinks=False, restartPolicy="Never", terminationGracePeriodSeconds=5,
                securityContext=dict(runAsNonRoot=True, runAsUser=10001, runAsGroup=10001, fsGroup=10001,
                                     seccompProfile=dict(type="RuntimeDefault")),
                nodeSelector={"kubernetes.io/os":"linux", "kubernetes.io/arch":"amd64",
                              "kubernetes.azure.com/agentpool":"system"})
    task = obj("Job", a.NS, "batch/v1",
               spec=dict(backoffLimit=0, completions=1, parallelism=1, activeDeadlineSeconds=90,
                         template=dict(metadata=dict(labels=labels, annotations=annotations), spec=spec)))
    return setup, task


def files(cfg):
    setup, job = build(cfg)
    # No RBAC, substitution or remote base in the optional GitOps path.
    return {"prepare.json": dict(apiVersion="v1", kind="List", items=setup), "job.json":job,
            "kustomization.yaml": dict(apiVersion="kustomize.config.k8s.io/v1beta1",
                                       kind="Kustomization", resources=["job.json"])}


def emit(cfg, dest):
    a.need(os.name == "posix" and os.environ.get("TRG_PRIVATE_RENDER") == "1" and
           cfg["opens_ns"] <= time.time_ns() <= cfg["expires_ns"]-90*a.SEC, "window")
    docs = files(cfg)
    dest.mkdir(mode=0o700, exist_ok=False)
    for filename, obj in docs.items():
        with (dest/filename).open("xb") as file:
            file.write(a.pack(obj)+b"\n")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--code-sha256"]:
            print(a.sha(source()))
        else:
            a.need(len(sys.argv) == 4, "config")
            emit(load(*sys.argv[1:3]), Path(sys.argv[3]))
    except Exception:
        sys.exit("PRIVATE_RENDER_REFUS")
