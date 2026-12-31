"""Static, private rendering for one time-bounded partial integration test."""
import argparse
import json
from pathlib import Path
import re

CONTROL="sha256:c867f1bce559d8b70dbf71c9bc2f0c23b03b7c4662d06a11e18ef966129a7787"
ELF="e793455470ec6a8baab2a9a54322e0d431ffba1bd43eab77895c138e4596b2cd"
RB="rbac.authorization.k8s.io"
API="trust.trustgap.io"
LABEL="trg32.io/link"
HOST="kubernetes.io/hostname"

def render(run,node,registry,digest):
    if not (re.fullmatch(r"trg32-link-[au]-\d\d",run,re.ASCII) and re.fullmatch(r"aks-[0-9a-z-]+",node)
            and re.fullmatch(r"[a-z0-9]+\.azurecr\.io",registry) and re.fullmatch(r"sha256:[0-9a-f]{64}",digest)):
        raise ValueError("invalid scope")
    ns="trg31-hc-"+run.split("-")[2]
    sys="trg31-hc-"+("u" if ns.endswith("a") else "a")
    actor=run+"-control"
    target=run+"-target"
    assessment=run+"-ata"
    leaf=registry+"/trg/d32-link@"+digest
    control=registry+"/trg/d32-control@"+CONTROL
    labels={LABEL:run}
    def obj(kind,space,name,api="v1",**kw):
        return dict(apiVersion=api,kind=kind,metadata=dict(name=name,namespace=space,labels=dict(labels)),**kw)
    def rule(group,res,verbs,names=()):
        d=dict(apiGroups=[group],resources=res.split(),verbs=verbs.split())
        if names:d["resourceNames"]=list(names)
        return d
    def role(space,rules):
        return [obj("Role",space,actor,RB+"/v1",rules=rules),
                obj("RoleBinding",space,actor,RB+"/v1",roleRef=dict(apiGroup=RB,kind="Role",name=actor),
                    subjects=[dict(kind="ServiceAccount",namespace=sys,name=actor)])]
    policy="trustgap-quarantine-"+target
    first=[obj("ServiceAccount",sys,actor,automountServiceAccountToken=False),
           obj("ConfigMap",sys,run,data={"bootstrap":"trg32/v1"})]
    first+=role(sys,[rule("","configmaps","get update",[run])])
    first+=role(ns,[rule(API,"artifacttrustassessments","get",[assessment]),
                    rule(API,"artifacttrustassessments/status","update",[assessment]),
                    rule("apps","deployments","get",[target]),rule("apps","replicasets","list"),
                    rule("","pods","list"),rule("","configmaps","get",["trustgap-controlled-evidence"]),
                    rule("","configmaps","create"),rule("","configmaps","get update",["trg31-anchor","trg31-decision"]),
                    rule("networking.k8s.io","networkpolicies","create"),
                    rule("networking.k8s.io","networkpolicies","get update delete",[policy])])
    def pod(name,space,service=None,ttl=240):
        spec=dict(nodeSelector={HOST:node,"kubernetes.io/os":"linux","kubernetes.io/arch":"amd64"},
                  automountServiceAccountToken=bool(service),enableServiceLinks=False,terminationGracePeriodSeconds=4,
                  restartPolicy="Never",activeDeadlineSeconds=ttl,containers=[],
                  securityContext=dict(seccompProfile=dict(type="RuntimeDefault")))
        if service:spec["serviceAccountName"]=service
        return obj("Pod",space,name,spec=spec)
    def basic(name,img,priv=False):
        caps={"drop":["ALL"]}
        if priv:caps["add"]=["NET_ADMIN","BPF"]
        return dict(name=name,image=img,imagePullPolicy="IfNotPresent",resources={"requests":{"cpu":"40m","memory":"32Mi"},
                    "limits":{"cpu":"500m","memory":"128Mi"}},securityContext=dict(runAsUser=0 if priv else 10001,
                    runAsNonRoot=not priv,readOnlyRootFilesystem=True,allowPrivilegeEscalation=False,privileged=False,
                    capabilities=caps))
    def field(name,path):
        return dict(name=name,valueFrom=dict(fieldRef=dict(fieldPath=path)))
    def args(role):
        return [field("POD_UID","metadata.uid"),field("POD_IP","status.podIP"),field("NS","metadata.namespace"),
                dict(name="ROLE",value=role),dict(name="RUN",value=run),dict(name="IMAGE_DIGEST",value=digest),dict(name="QUALIFIED_ELF",value=ELF)]
    def scope(name):
        return [dict(configMapRef=dict(name=name))]
    peers={}
    for role in ("client","witness"):
        p=pod(run+"-"+role,ns,ttl=150)
        ctr=basic(role,leaf)
        ctr["env"]=args(role)
        p["spec"]["containers"].append(ctr)
        peers[role]=p
    dep=pod(target,ns)
    spec=dep["spec"]
    for k in ("activeDeadlineSeconds","restartPolicy"):spec.pop(k)
    spec["securityContext"]["fsGroup"]=10001
    spec["volumes"]=[dict(name="relay",emptyDir=dict(medium="Memory",sizeLimit="1Mi"))]
    for init in (False,True):
        ctr=basic("trg31-gate" if init else "app",leaf,not init)
        ctr["env"]=args("relay" if init else "target")
        ctr["volumeMounts"]=[dict(name="relay",mountPath="/relay",readOnly=not init)]
        if init:
            ctr["restartPolicy"]="Always"
            spec["initContainers"]=[ctr]
        else:
            ctr["envFrom"]=scope(run+"-scope")
            spec["containers"]=[ctr]
    lab={"trg31.io/target":target,LABEL:run}
    first.append(obj("Deployment",ns,target,"apps/v1",spec=dict(replicas=0,selector=dict(matchLabels=lab),
        strategy=dict(type="Recreate"),template=dict(metadata=dict(labels=lab),spec=spec))))
    first.append(obj("ArtifactTrustAssessment",ns,assessment,API+"/v1alpha1",spec=dict(
        workload=dict(kind="Deployment",name=target,namespace=ns),artifactRef=leaf,criticality="High",
        schedulingStrategy="PeriodicUniform",stalenessBudget="1s",
        sources=[dict(type="ControlledEvidence",degradedCeiling="12s",untrustedCeiling="24s")],
        enforcementPolicy=dict(onRevoked="quarantine",onUntrusted="quarantine",onDegraded="quarantine"))))
    for role in ("source","control"):
        p=pod(run+"-"+role,sys,actor if role=="control" else None)
        ctr=basic(role,control)
        ctr["envFrom"]=scope(run+"-scope")
        spec=p["spec"]
        spec["securityContext"]["fsGroup"]=10001
        spec["volumes"]=[dict(name="sign",secret=dict(secretName=run+"-"+role,defaultMode=288))]
        if role=="control":
            ctr.update(command=["/operator32"],args=["--leader-elect=false","--max-concurrent-reconciles=1",
                "--metrics-bind-address=127.0.0.1:18771","--metrics-secure=false","--health-probe-bind-address=127.0.0.1:18772"])
            ctr["volumeMounts"]=[dict(name="sign",mountPath="/trg32-decision",readOnly=True)]
        else:
            ctr["args"]=["signer"]
            spec["volumes"].append(dict(name="state",emptyDir=dict(sizeLimit="8Mi")))
            ctr["volumeMounts"]=[dict(name="sign",mountPath="/signer",readOnly=True),dict(name="state",mountPath="/state")]
        spec["containers"]=[ctr]
        peers[role]=p
    return dict(run=run,ns=ns,sys=sys,node=node,target=target,ata=assessment,policy=policy,leaf=leaf,controlImage=control,
                setup=first,**peers)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("run","node","registry","digest"):p.add_argument("--"+name,required=True)
    p.add_argument("--out",type=Path,required=True)
    o=p.parse_args()
    doc=render(o.run,o.node,o.registry,o.digest)
    with o.out.open("xb") as f:f.write(json.dumps(doc,separators=(",",":"),sort_keys=True).encode()+b"\n")
