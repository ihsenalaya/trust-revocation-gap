"""Private renderer for one short-lived internal bridge, no workload credentials."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"install"))
import bridge
NS="trg32-nv"
NAME="nv32-bridge"
IMAGE="/trg/p1432@sha256:6835027052236d684984b1ebf363e88e4c4f31fafe46fe4862d8a4a2a96433dd"

def render(registry,run,node,namespace_uid):
    if not (re.fullmatch(r"[a-z0-9]{5,50}\.azurecr\.io",registry) and re.fullmatch("nv32-[a-z0-9]{8}",run)
        and re.fullmatch("[a-z0-9][-a-z0-9]{0,62}",node) and re.fullmatch("[a-f0-9-]{36}",namespace_uid)):
        raise ValueError("identity")
    tags={"app":NAME,"trg31.io/nv-install":run}
    def meta(name):
        return dict(name=name,namespace=NS,labels=tags,
            annotations={"trg31.io/nv-namespace-uid":namespace_uid})
    data={name.replace("/","_"):raw.decode() for name,raw in bridge.content().items()}
    for name in ("authorize.py","relay.py"):
        data[name]=(HERE/name).read_text(encoding="utf-8")
    cm=dict(apiVersion="v1",kind="ConfigMap",metadata=meta(NAME),immutable=True,data=data)
    paths=[dict(key=k,path="adapter/probe.py" if k=="adapter_probe.py" else k) for k in sorted(data)]
    volumes=[dict(name="program",configMap=dict(name=NAME,items=paths)),
         dict(name="ca",configMap=dict(name="nv32-api-ca")),
         dict(name="admin",secret=dict(secretName="neuvector-bootstrap-secret",defaultMode=288)),
         dict(name="private",emptyDir=dict(medium="Memory",sizeLimit="4Mi"))]
    def side(init):
        cmds=["python3","-I","-B","/program/authorize.py" if init else "/program/relay.py"]
        if not init:cmds.append("hold")
        mounts=[dict(name=k,mountPath="/"+k,readOnly=k!="private") for k in ("program","ca","private")]
        if init:mounts.append(dict(name="admin",mountPath="/bootstrap",readOnly=True))
        return dict(name="bootstrap" if init else "bridge",command=cmds,image=registry+IMAGE,imagePullPolicy="IfNotPresent",
            resources={"requests":{"cpu":"30m","memory":"32Mi"},"limits":{"cpu":"500m","memory":"160Mi"}},
            securityContext=dict(runAsNonRoot=True,runAsUser=10001,runAsGroup=10001,readOnlyRootFilesystem=True,
                allowPrivilegeEscalation=False,privileged=False,capabilities=dict(drop=["ALL"])),
            env=[dict(name="NV_RUN",value=run)],volumeMounts=mounts)
    spec=dict(nodeSelector={"kubernetes.io/hostname":node,"kubernetes.io/os":"linux","kubernetes.io/arch":"amd64"},
        activeDeadlineSeconds=3500,restartPolicy="Never",terminationGracePeriodSeconds=4,enableServiceLinks=False,
        automountServiceAccountToken=False,securityContext=dict(fsGroup=10001,seccompProfile=dict(type="RuntimeDefault")),
        volumes=volumes,initContainers=[side(True)],containers=[side(False)])
    pod=dict(apiVersion="v1",kind="Pod",metadata=meta(NAME),spec=spec)
    pod["metadata"]["annotations"]["trg31.io/code"]=hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()
    return dict(apiVersion="v1",kind="List",items=[cm,pod])

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("registry","run","node","namespace-uid"):p.add_argument("--"+arg,required=True)
    opt=p.parse_args()
    print(json.dumps(render(**vars(opt)),sort_keys=True,separators=(",",":")))
