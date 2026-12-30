"""Direct kubectl renderer. Never emit publication data or cloud credentials to disk."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
AKS=HERE.parents[1]
sys.path[:0]=[str(HERE),str(AKS/"p5q")]
from layout import MATRIX,need,verify_inputs
import images

SINK="trg-q1"
GROUP="trust.trustgap.io"
RBAC="rbac.authorization.k8s.io"
ACC="q1-collector"
KEYS={"TRG_PRIMARY","TRG_SECONDARY","TRG_PRIMARY_CLIENT_ID","TRG_SECONDARY_CLIENT_ID","AZURE_TENANT_ID"}
sha=lambda b:hashlib.sha256(b).hexdigest()


def obj(version,kind,namespace,name,labels=None,**kwargs):
    return dict(apiVersion=version,kind=kind,metadata=dict(namespace=namespace,name=name,labels=labels or {}),**kwargs)


def grant(group,resource,verbs,names=None):
    v=dict(apiGroups=[group],resources=[resource],verbs=verbs.split())
    if names:v.update(resourceNames=names)
    return v


def assessments(d,arm):
    ns=arm["namespace"]
    rank="r%02d"%arm["rank"]
    ceiling=1080//d["budget"]
    tau=ceiling if arm["mode"]=="a" else 720//d["budget"]
    for row in images.variants():
        slot=row["slot"]
        labels={"trg.campaign/id":"trg31-hc","trg.campaign/slot":slot,
                "trg31.io/rank":rank,"trg31.io/a88":d["run"]}
        spec=dict(artifactRef=d["registry"]+"/trg/p5@"+row["manifest"],
            workload=dict(kind="Deployment",namespace=ns,name="p5-"+slot),
            criticality=slot.split("-")[0].capitalize(),schedulingStrategy=arm["strategy"],
            stalenessBudget=f"{tau}s",sources=[dict(type="ControlledEvidence",
            degradedCeiling=f"{ceiling}s",untrustedCeiling="120s")],
            enforcementPolicy=dict(onRevoked="audit",onUntrusted="audit",onDegraded="audit"))
        yield obj(GROUP+"/v1alpha1","ArtifactTrustAssessment",ns,"p5-"+rank+"-"+slot,labels,spec=spec)


def render(opt,previous):
    d=verify_inputs(opt)
    name=d["run"]
    d.update(registry=opt.registry,node=opt.node,revision=opt.revision,digest=opt.digest)
    need(previous["metadata"]["namespace"]==SINK and previous["spec"]["serviceAccountName"]==ACC
         and previous["status"]["phase"]=="Succeeded","previous")
    storage={x["name"]:x["value"] for x in previous["spec"]["containers"][0]["env"] if x["name"] in KEYS}
    need(set(storage)==KEYS and storage["TRG_PRIMARY"]!=storage["TRG_SECONDARY"],"storage")
    pins=json.loads((AKS/"hg/images.json").read_bytes())["pins"]
    need(sha((AKS/"p5q/images.py").read_bytes())==pins["modules"]["images.py"],"inventory")
    for mode in ("a","u"):
        ns="trg31-hc-"+mode
        atas=[o for a in d["items"] if a["mode"]==mode for o in assessments(d,a)]
        names=[a["metadata"]["name"] for a in atas]
        need(len(set(names))==len(names)==(24 if mode=="a" else 12),"count")
        cms=sorted({"trustgap-controlled-evidence-"+a["metadata"]["labels"]["trg31.io/rank"] for a in atas})
        rules=[grant("","pods","list"),grant("apps","replicasets","list"),
               grant("apps","deployments","get list"),grant("","configmaps","create"),
               grant("","configmaps","get",cms),grant(GROUP,"artifacttrustassessments","get list"),
               grant(GROUP,"artifacttrustassessments/status","get update",names)]
        yield obj(RBAC+"/v1","Role",ns,name,rules=rules)
        yield obj(RBAC+"/v1","RoleBinding",ns,name,roleRef=dict(apiGroup=RBAC,kind="Role",name=name),
                  subjects=[dict(kind="ServiceAccount",namespace=SINK,name=ACC)])
        yield from atas
    templates=[json.loads(i) for i in (AKS/"first/objects.yaml").read_bytes().split(b"\n---\n")]
    pod,=[t for t in templates if t["kind"]=="Pod" and t["metadata"]["name"]==ACC]
    net,=[t for t in templates if t["kind"]=="NetworkPolicy" and t["metadata"]["name"]=="q1-sink"]
    labels={"trg31.io/a88":name}
    net["metadata"]["name"]=name
    net["spec"].update(podSelector=dict(matchLabels=labels),ingress=[])
    yield net
    code={k:(HERE/k).read_text(encoding="utf-8") for k in ("layout.py","trial.py")}
    dual=(AKS/"first/spool/dual.py").read_text(encoding="utf-8")
    need(dual.count("q1/")==1 and sha(dual.replace("q1/","hc/").encode())==pins["dual_sha256"],"dual")
    code["replica.py"]=dual.replace("q1/","a88/")
    d.update(pins=pins,code={k:sha(v.encode()) for k,v in code.items()})
    code["trial.json"]=json.dumps(d,sort_keys=True,separators=(",",":"))
    yield obj("v1","ConfigMap",SINK,name,immutable=True,data=code)
    pod["metadata"].update(name=name,labels=labels)
    s=pod["spec"]
    s.pop("affinity",None)
    s.update(activeDeadlineSeconds=840,nodeSelector={"kubernetes.io/hostname":opt.node})
    s["volumes"][0]["configMap"]["name"]=name
    s["securityContext"]["fsGroupChangePolicy"]="OnRootMismatch"
    c,=s["containers"]
    c.update(command=["python3","-I","-B","-u","/code/trial.py"],image=opt.registry+"/trg/adaptive88b@"+opt.digest,
             env=[dict(name=k,value=v) for k,v in sorted(storage.items())]+[
             dict(name="POD_UID",valueFrom=dict(fieldRef=dict(fieldPath="metadata.uid"))),
             dict(name="REGISTRY",value=opt.registry),dict(name="REVISION",value=opt.revision),
             dict(name="A88_NAME",value=name),dict(name="A88_PIN",value=sha(code["trial.json"].encode()))])
    c["volumeMounts"][-1]["subPath"]=name+"-only"
    yield pod


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--block",choices=MATRIX,required=True)
    p.add_argument("--attempt",type=int,required=True)
    for k in ("digest","registry","revision","node"):
        p.add_argument("--"+k,required=True)
    opt=p.parse_args()
    items=list(render(opt,json.load(sys.stdin)))
    need(len(items)==43,"objects")
    for objdata in items:
        objdata["metadata"].setdefault("labels",{})["trg31.io/a88"]=verify_inputs(opt)["run"]
    print(json.dumps(dict(apiVersion="v1",kind="List",items=items),separators=(",",":")))
