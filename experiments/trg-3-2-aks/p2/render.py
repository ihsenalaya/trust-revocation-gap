"""Render three non-privileged, bounded Pods and one isolated ingress intervention."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

IMAGE="/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824"
NS="trg31-hc-a"
CLIENT="trg31-hc-u"
RUN="trg32.io/http-run"
ROLE="trg32.io/http-role"

def render(run,node,registry):
    if not (re.fullmatch(r"trg32-p2-[0-9]{2}",run) and re.fullmatch(r"aks-[0-9a-z-]+",node)
            and re.fullmatch(r"[a-z0-9]{5,50}\.azurecr\.io",registry)):
        raise ValueError("scope")
    src=Path(__file__).with_name("probe.py").read_text(encoding="utf-8")
    compile(src,"probe.py","exec")
    if "$(" in src:raise ValueError("env expansion")
    image=registry+IMAGE
    def field(name,path):
        return dict(name=name,valueFrom=dict(fieldRef=dict(fieldPath=path)))
    def pod(role):
        labels={RUN:run,ROLE:role}
        scope=CLIENT if role=="client" else NS
        c=dict(name="http",image=image,imagePullPolicy="IfNotPresent",
            resources={"requests":{"cpu":"25m","memory":"32Mi"},"limits":{"cpu":"250m","memory":"96Mi"}},
            securityContext=dict(readOnlyRootFilesystem=True,allowPrivilegeEscalation=False,capabilities=dict(drop=["ALL"])),
            env=[field("SELF_UID","metadata.uid"),field("SELF_IP","status.podIP")],
            command=["python3","-I","-B","-u","-c",src],args=[run,role,"{}"],
            volumeMounts=[dict(name="signal",mountPath="/state")])
        spec=dict(automountServiceAccountToken=False,serviceAccountName="workload",enableServiceLinks=False,
            containers=[c],restartPolicy="Never",terminationGracePeriodSeconds=2,activeDeadlineSeconds=200,
            volumes=[dict(name="signal",emptyDir=dict(medium="Memory",sizeLimit="1Mi"))],
            nodeSelector={"kubernetes.io/hostname":node,"kubernetes.io/os":"linux","kubernetes.io/arch":"amd64"},
            securityContext=dict(runAsNonRoot=True,runAsUser=65532,runAsGroup=65532,fsGroup=65532,
                                 seccompProfile=dict(type="RuntimeDefault")))
        return dict(apiVersion="v1",kind="Pod",metadata=dict(namespace=scope,name=run+"-"+role,labels=labels),spec=spec)
    policy=dict(apiVersion="networking.k8s.io/v1",kind="NetworkPolicy",
        metadata=dict(name=run+"-deny",namespace=NS,labels={RUN:run}),
        spec=dict(podSelector=dict(matchLabels={RUN:run,ROLE:"target"}),policyTypes=["Ingress"]))
    return dict(schema="trg.p2.intervention/1",run=run,node=node,registry=registry,image=image,ns=NS,client_ns=CLIENT,
                source_sha256=hashlib.sha256(src.encode()).hexdigest(),policy=policy,
                pods={r:pod(r) for r in ("target","witness","client")})

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("run","node","registry"):p.add_argument("--"+name,required=True)
    p.add_argument("--out",type=Path)
    opt=p.parse_args()
    output=(json.dumps(render(opt.run,opt.node,opt.registry),sort_keys=True,separators=(",",":"))+"\n").encode()
    if opt.out:
        with opt.out.open("xb") as f:f.write(output)
    else:sys.stdout.buffer.write(output)
