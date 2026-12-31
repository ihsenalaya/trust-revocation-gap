"""Static laboratory scope, no authority or private credentials in the plan."""
import argparse
import json
from pathlib import Path
import re
LABEL="trg32.io/livegen"
HOST="kubernetes.io/hostname"
def render(run,node,registry,digest):
    for value,pattern in ((run,r"trg32-livegen-[au]-\d\d"),(node,r"aks-[0-9a-z-]+"),
            (registry,r"[a-z0-9]+\.azurecr\.io"),(digest,r"sha256:[a-f0-9]{64}")):
        if not re.fullmatch(pattern,value,re.ASCII):raise ValueError("scope")
    ns="trg31-hc-"+run.split("-")[2]
    sys="trg31-hc-"+("a" if ns.endswith("u") else "u")
    image=registry+"/trg/d32-livegen@"+digest
    plan=dict(run=run,node=node,ns=ns,sys=sys,image=image)
    for role in ("journal","client","target"):
        meta=dict(name=run+"-"+role,namespace=sys if role=="journal" else ns,labels={LABEL:run})
        env=[dict(name=k,value=v) for k,v in (("RUN",run),("IMAGE",image),("ROLE",role))]
        for k,v in (("POD_UID","metadata.uid"),("POD_IP","status.podIP"),("NS","metadata.namespace")):
            env.append(dict(name=k,valueFrom=dict(fieldRef=dict(fieldPath=v))))
        c=dict(name=role,image=image,imagePullPolicy="IfNotPresent",env=env,
               resources=dict(requests=dict(cpu="40m",memory="32Mi"),limits=dict(cpu="500m",memory="128Mi")),
               securityContext=dict(runAsUser=10001,runAsNonRoot=True,readOnlyRootFilesystem=True,
                                    allowPrivilegeEscalation=False,privileged=False,capabilities=dict(drop=["ALL"])))
        s=dict(serviceAccountName="workload",automountServiceAccountToken=False,enableServiceLinks=False,
               nodeSelector={HOST:node,"kubernetes.io/os":"linux","kubernetes.io/arch":"amd64"},
               activeDeadlineSeconds=180,restartPolicy="Never",terminationGracePeriodSeconds=4,
               securityContext=dict(seccompProfile=dict(type="RuntimeDefault")),containers=[c])
        if role=="journal":
            s["securityContext"]["fsGroup"]=10001
            s["volumes"]=[dict(name="release",emptyDir=dict(medium="Memory",sizeLimit="1Mi"))]
            c["volumeMounts"]=[dict(name="release",mountPath="/release")]
        else:
            for k in ("AUTHORITY_UID","AUTHORITY_IP","AUTHORITY_KEY","SOURCE_KEY"):
                env.append(dict(name=k,value="PENDING"))
        plan[role]=dict(apiVersion="v1",kind="Pod",metadata=meta,spec=s)
    return plan

def dump(plan):
    return json.dumps(plan,sort_keys=True,separators=(",",":")).encode()+b"\n"
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for a in ("run","node","registry","digest"):p.add_argument("--"+a,required=True)
    p.add_argument("--out",type=Path,required=True)
    o=p.parse_args()
    with o.out.open("xb") as f:f.write(dump(render(o.run,o.node,o.registry,o.digest)))
