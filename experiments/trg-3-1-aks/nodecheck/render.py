"""Objets Kubernetes au format JSON List, réservés à l'orchestrateur privé."""
import json
import os
from pathlib import Path
import sys
import time

BASE = Path(__file__).resolve().parent
STORAGE = BASE.parent/"storage"
sys.path.insert(0,str(BASE))
import bounds as b
from probe import PORT, digest_files, key_names

PY = ("bounds.py","probe.py","seal.py")
LEDGER = ("blob.py","collector.py")
RBAC = "rbac.authorization.k8s.io"
NET = "networking.k8s.io/v1"


def pins():
    return dict(code_sha256=digest_files(BASE, PY), storage_sha256=digest_files(STORAGE, LEDGER))


def object_(kind, name, api="v1", **fields):
    meta = dict(name=name)
    if not kind.startswith("Cluster"):
        meta["namespace"] = b.NS
    return dict(kind=kind,apiVersion=api,metadata=meta,**fields)


def cm(name, folder, keys):
    return object_("ConfigMap",name,immutable=True,
                   data={k:(folder/k).read_bytes().decode("utf-8") for k in keys})


def pod_labels(cfg, role=None):
    labels = {"trg.audit/session":cfg["session"]}
    if role:
        labels["trg.audit/role"] = role
    return labels


def policy(cfg, role):
    def peer(target):
        return {"podSelector":{"matchLabels":pod_labels(cfg,target)}}
    dns = {"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}},
           "podSelector":{"matchLabels":{"k8s-app":"kube-dns"}}}
    wire = [dict(protocol="TCP",port=PORT)]
    egress = [dict(to=[dns],ports=[dict(protocol=proto,port=53) for proto in ("UDP","TCP")]),
              dict(to=[{"ipBlock":{"cidr":cfg[k]+"/32"}} for k in ("api_service","api_private")],
                   ports=[dict(protocol="TCP",port=443)])]
    ingress = []
    if role == "a":
        egress.append(dict(to=[peer("b")],ports=wire))
    else:
        ingress.append({"from":[peer("a")],"ports":wire})
    return object_("NetworkPolicy", b.evidence_name(cfg)+"-"+role, NET,
                   spec=dict(podSelector=dict(matchLabels=pod_labels(cfg,role)),
                             policyTypes=["Ingress","Egress"],ingress=ingress,egress=egress))


def permissions(cfg, role):
    name = b.evidence_name(cfg)+"-"+role
    sa = object_("ServiceAccount", name, automountServiceAccountToken=False)
    yield sa
    for level, rules in [
        ("Cluster", [dict(apiGroups=[""], resources=["nodes"], resourceNames=[cfg["nodes"][role]["name"]],
                          verbs=["get"]),
                     dict(apiGroups=[""], resources=["namespaces"], resourceNames=[b.NS,"kube-system"],
                          verbs=["get"])]),
        ("", [dict(apiGroups=[""], resources=["configmaps"], resourceNames=[name], verbs=["get","patch"])])]:
        yield object_(level+"Role", name, RBAC+"/v1", rules=rules)
        yield object_(level+"RoleBinding",name,RBAC+"/v1",
                      roleRef=dict(apiGroup=RBAC,kind=level+"Role",name=name),
                      subjects=[dict(kind="ServiceAccount",name=name,namespace=b.NS)])


def job(cfg, role):
    root = b.evidence_name(cfg)
    name = root+"-"+role
    seal = role == "seal"
    labels = pod_labels(cfg, role)
    env = [dict(name="TRG_INVENTORY_SHA256",value=b.sha(b.pack(cfg)))]
    volumes, mounts = [], []

    def mount(volume, path, read=True):
        volumes.append(volume)
        mounts.append(dict(name=volume["name"],readOnly=read,mountPath=path))

    def config(label, path):
        mount(dict(name=label,configMap=dict(name=root+"-"+label)), path)

    config("code", "/opt/trg/nodecheck")
    config("config", "/config")
    mount(dict(name="secret",secret=dict(secretName=root+"-key", defaultMode=0o440,
                                         items=[dict(key=k,path=k) for k in key_names(role)])), "/key")
    if seal:
        labels["azure.workload.identity/use"] = "true"
        for k in ("a","b"):
            config(k,"/reports/"+k)
        config("storage","/opt/trg/storage")
        mount(dict(name="spool",emptyDir=dict(medium="Memory",sizeLimit="16Mi")), "/spool",False)
        env.extend([dict(name="TRG_PRIMARY",value="trg31apr19d3b7b261229"),
                    dict(name="TRG_SECONDARY",value="trg31bpr19d3b7b261229")])
    else:
        sources = [dict(serviceAccountToken=dict(path="token",expirationSeconds=600)),
                   dict(configMap=dict(name="kube-root-ca.crt",items=[dict(key="ca.crt",path="ca.crt")]))]
        mount(dict(name="api", projected=dict(defaultMode=0o440,sources=sources)), "/api")
        env.extend(dict(name=k,valueFrom=dict(fieldRef=dict(fieldPath=v))) for k,v in
                   (("POD_UID","metadata.uid"), ("NODE_NAME","spec.nodeName"), ("POD_IP","status.podIP")))
    cmd = ["python3","-I","-B","-S","/opt/trg/nodecheck/"+("seal.py" if seal else "probe.py")]
    if not seal:
        cmd.append(role)
    target = cfg["nodes"]["a" if seal else role]["name"]
    node = {"nodeSelectorTerms":[dict(matchFields=[dict(key="metadata.name",operator="In",values=[target])])]}
    container = dict(name="nodecheck",image=b.IMAGE,imagePullPolicy="IfNotPresent",command=cmd,env=env,
                     securityContext=dict(readOnlyRootFilesystem=True,allowPrivilegeEscalation=False,
                                          capabilities=dict(drop=["ALL"])),
                     resources=dict(requests={"cpu":"150m","memory":"96Mi","ephemeral-storage":"8Mi"},
                                    limits={"cpu":"1","memory":"256Mi","ephemeral-storage":"32Mi"}),
                     volumeMounts=mounts)
    spec = dict(serviceAccountName="trg-collector" if seal else name,
                automountServiceAccountToken=False, restartPolicy="Never",terminationGracePeriodSeconds=10,
                securityContext=dict(runAsNonRoot=True,runAsUser=10001,runAsGroup=10001,fsGroup=10001,
                                     seccompProfile=dict(type="RuntimeDefault")),
                affinity=dict(nodeAffinity=dict(requiredDuringSchedulingIgnoredDuringExecution=node)),
                containers=[container], volumes=volumes)
    return object_("Job",name,"batch/v1",spec=dict(backoffLimit=0, completions=1, parallelism=1,
                   activeDeadlineSeconds=300, template=dict(metadata=dict(labels=labels),spec=spec)))


def resources(cfg):
    b.inventory(cfg)
    root = b.evidence_name(cfg)
    out = [cm(root+"-code",BASE,PY),cm(root+"-storage",STORAGE,LEDGER),
           object_("ConfigMap",root+"-config",immutable=True,data={"inventory.json":b.pack(cfg).decode()})]
    for role in ("a","b"):
        out.extend(permissions(cfg,role))
        out.append(policy(cfg,role))
        out.append(object_("ConfigMap",root+"-"+role,data={"state":"empty"}))
    out.append(object_("Service",root+"-b",spec=dict(type="ClusterIP",selector=pod_labels(cfg,"b"),
               ports=[dict(name="sync",protocol="TCP",port=PORT,targetPort=PORT)])))
    return {"preparation":out, "sondes":[job(cfg,role) for role in ("b","a")], "scellement":[job(cfg,"seal")]}


def main():
    if sys.argv[1:] == ["--pins"]:
        print(b.pack(pins()).decode())
        return
    b.need(len(sys.argv) == 4 and os.environ.get("TRG_NODECHECK_AZURE") == "1"
           and os.name == "posix", "admission")
    raw = Path(sys.argv[1]).read_bytes()
    b.need(len(raw) < 32768 and b.sha(raw) == sys.argv[2], "inventory")
    cfg = b.inventory(json.loads(raw))
    b.need(all(cfg[k] == v for k,v in pins().items()) and
           cfg["opens_ns"] <= time.time_ns() <= cfg["expires_ns"]-180*b.SECOND, "scope")
    objects = resources(cfg)
    dest = Path(sys.argv[3])
    dest.mkdir(mode=0o700, exist_ok=False)
    for name, items in objects.items():
        with (dest/(name+".json")).open("xb") as file:
            file.write(b.pack(dict(apiVersion="v1",kind="List",items=items))+b"\n")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("NODECHECK_RENDER_REFUS")
