"""ACR-only rendering. No cluster-wide Flux configuration, no secret in this tree."""
from pathlib import Path
import ast,copy,hashlib,json
root=Path("/release/experiments/trg-3-1-aks/ata1")
ns="trg-q1"
def digest(b):return hashlib.sha256(b).hexdigest()
raw=Path("ata.json").read_bytes()
import os,runpy
os.environ["TRG_SPEC_SHA"]=digest(raw)
validated=runpy.run_path("install.py")["manifest"](raw)
assert validated == json.loads(raw)["spec"]
ata=json.loads(raw)
assert ata["metadata"]["name"]=="artifacttrustassessments.trust.trustgap.io" and ata["kind"]=="CustomResourceDefinition"
s=ata["spec"]
assert s["group"]=="trust.trustgap.io" and s["scope"]=="Namespaced" and len(s["versions"])==1
v=s["versions"][0]
assert v["name"]=="v1alpha1" and v["served"] and v["storage"] and "status" in v["subresources"]
data=Path("first/objects.yaml").read_bytes()
assert digest(data)=="e5333086be9cd9c85f3dfdd6cd43c23b279e103ee5fdc0115d540d0ff7f48664"
old=[json.loads(i) for i in data.split(b'\n---\n')]
def find(k,n):return copy.deepcopy(next(a for a in old if a["kind"]==k and a["metadata"]["name"]==n))
prep=[];jobs=[]
def item(kind,name,**kw):
    ver="rbac.authorization.k8s.io/v1" if kind.startswith("Role") else "v1"
    return dict(apiVersion=ver,kind=kind,metadata=dict(name=name,namespace=ns),**kw)
prep.append(item("ServiceAccount","ata1-installer",automountServiceAccountToken=False))
cm=item("ConfigMap","ata1-note",data={"phase":"bootstrap"})
cm["metadata"]["annotations"]={"kustomize.toolkit.fluxcd.io/ssa":"IfNotPresent"}
prep.append(cm)
summ={}
for role,sa in [("install","ata1-installer"),("report","q1-collector")]:
    n="ata1-"+role
    verbs=["get","update"] if role=="install" else ["get"]
    prep.append(item("Role",n,rules=[{"apiGroups":[""],"resources":["configmaps"],"resourceNames":["ata1-note"],"verbs":verbs}]))
    prep.append(item("RoleBinding",n,roleRef=dict(apiGroup="rbac.authorization.k8s.io",kind="Role",name=n),subjects=[dict(kind="ServiceAccount",name=sa,namespace=ns)]))
    net=find("NetworkPolicy","q1-sink")
    net["metadata"]["name"]=n
    net["spec"].update(podSelector={"matchLabels":{"ata1-task":role}},ingress=[])
    prep.append(net)
    pod=find("Pod","q1-collector")
    pod["metadata"]={"namespace":ns,"name":n,"labels":{"ata1-task":role},"annotations":{"kustomize.toolkit.fluxcd.io/ssa":"IfNotPresent"}}
    p=pod["spec"]
    del p["affinity"]
    p.update(serviceAccountName=sa,activeDeadlineSeconds=360,automountServiceAccountToken=True)
    p["volumes"]=p["volumes"][:2]
    p["volumes"][0]["configMap"]["name"]=n
    c=p["containers"][0]
    c["volumeMounts"]=c["volumeMounts"][:2]
    c["image"]="mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
    files={role+".py":Path(role+".py").read_text()}
    if role=="install":
        c["volumeMounts"][1]["mountPath"]="/var/run/trg"
        c["env"]=[{"name":"AZURE_TENANT_ID","value":"${AZURE_TENANT_ID}"},{"name":"TRG_INSTALL_CLIENT_ID","value":"${TRG_INSTALL_CLIENT_ID}"},{"name":"TRG_SPEC_SHA","value":digest(raw)}]
        files["ata.json"]=raw.decode()
    else:
        files["dual.py"]=Path("first/spool/dual.py").read_text().replace('startswith("q1/")','startswith("ata1/")')
        c["env"]=[x for x in c["env"] if x["name"] not in ("POD_UID","ROLE")]
    for name,val in files.items():
        if name.endswith(".py"):ast.parse(val)
        assert "$"+"{" not in val
    pins={k:digest(x.encode()) for k,x in files.items()}
    summ.update(pins)
    c["command"][-1]="import hashlib,pathlib,runpy; h="+repr(pins)+"; all(hashlib.sha256(pathlib.Path('/code',p).read_bytes()).hexdigest()==v for p,v in h.items()) or __import__('sys').exit(71); runpy.run_path('/code/"+role+".py',run_name='__main__')"
    ast.parse(c["command"][-1])
    prep.append(item("ConfigMap",n,immutable=True,data=files))
    jobs.append(pod)
for name,objects in [("accounts",prep),("job",jobs)]:
    folder=root/name
    folder.mkdir(parents=True)
    resources=[]
    for j,obj in enumerate(objects):
        fn="object-%02d.yaml"%j
        (folder/fn).write_text(json.dumps(obj,sort_keys=True,ensure_ascii=False))
        resources.append(fn)
    (folder/"kustomization.yaml").write_text(json.dumps(dict(apiVersion="kustomize.config.k8s.io/v1beta1",kind="Kustomization",namespace=ns,resources=resources)))
print("Q1_BUNDLE",json.dumps(dict(scope="ata1",sha=summ,objects=len(prep)+len(jobs)),sort_keys=True))
