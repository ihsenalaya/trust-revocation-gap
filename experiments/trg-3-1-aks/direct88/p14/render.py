"""Emit List for creation in existing AKS lab namespaces. No cluster calls."""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
NS = "trg31-hc-u"
SINK = "trg-q1"
ROLE = "trg31.io/p14-observer"
SENDER = "trg31.io/p14-sink"
PYTHON = "/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824"
APP = "/trg/p5@sha256:8c07cbfaf0baa3598dd780f788ce88caf74cc26e4d8cf9c0ab73a2fbc337c620"
LOCK = dict(readOnlyRootFilesystem=True,allowPrivilegeEscalation=False,capabilities=dict(drop=["ALL"]))
NET = "networking.k8s.io/v1"
RBAC = "rbac.authorization.k8s.io/v1"


def obj(ns, kind, name, version="v1", **fields):
    return dict(apiVersion=version,kind=kind,metadata=dict(namespace=ns,name=name),**fields)


def field(name, path):
    return dict(name=name,valueFrom=dict(fieldRef=dict(fieldPath=path)))


def peer(ns, label, name):
    return dict(namespaceSelector=dict(matchLabels={"kubernetes.io/metadata.name":ns}),
                podSelector=dict(matchLabels={label:name}))


def code(ns, name, files):
    return obj(ns,"ConfigMap",name,immutable=True,data={f:(HERE/f).read_text(encoding="utf-8") for f in files})


def readers(args):
    name = "p14-"+args.attempt
    live = args.mode == "run"
    labels = {ROLE:name}
    outbound = [dict(to=[peer(SINK,SENDER,name)],ports=[dict(protocol="TCP",port=8079)]),
                dict(to=[peer("kube-system","k8s-app","kube-dns")],
                     ports=[dict(protocol=p,port=53) for p in ("UDP","TCP")])] if live else []
    yield obj(NS,"NetworkPolicy",name,NET,spec=dict(podSelector=dict(matchLabels=labels),
        policyTypes=["Ingress","Egress"], ingress=[], egress=outbound))
    yield code(NS,name,["observer.py","emit.py"] if live else ["observer.py"])
    for idx,node in enumerate(args.nodes):
        pod = obj(NS,"Pod",name+"-n"+str(idx))
        pod["metadata"]["labels"] = labels
        mounts = [("runtime","/run/containerd/containerd.sock","Socket","/cri/containerd.sock"),
                  ("crictl",args.crictl,"File","/bin-host/crictl"),
                  ("cgroup","/sys/fs/cgroup","Directory","/host-cgroup")]
        c = dict(name="observe",image=args.registry+PYTHON,imagePullPolicy="IfNotPresent",
                 command=["python3","-I","-B","/code/observer.py","observe" if live else "check"],
                 securityContext=LOCK,env=[field("POD_UID","metadata.uid"),field("NODE","spec.nodeName"),
                 dict(name="RUN",value=name)],resources=dict(requests=dict(cpu="40m",memory="64Mi"),
                                                            limits=dict(cpu="1",memory="256Mi")),
                 volumeMounts=[dict(name="code",mountPath="/code",readOnly=True)]+
                     [dict(name=k,mountPath=dest,readOnly=True) for k,_,_,dest in mounts])
        pod["spec"] = dict(serviceAccountName="workload",automountServiceAccountToken=False,
            securityContext=dict(runAsUser=0,runAsGroup=0,seccompProfile=dict(type="RuntimeDefault")),
            restartPolicy="Never",activeDeadlineSeconds=510 if live else 60,enableServiceLinks=False,
            hostPID=True,nodeSelector={"kubernetes.io/hostname":node},containers=[c],
            volumes=[dict(name="code",configMap=dict(name=name))]+
                [dict(name=k,hostPath=dict(path=path,type=t)) for k,path,t,_ in mounts])
        yield pod


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode",choices=("check","run"))
    parser.add_argument("--registry",required=True)
    parser.add_argument("--nodes",nargs=2,required=True)
    parser.add_argument("--attempt",required=True)
    parser.add_argument("--unit")
    parser.add_argument("--retry-of",default=None)
    parser.add_argument("--crictl",choices=["/usr/local/bin/crictl","/usr/bin/crictl"],default="/usr/bin/crictl")
    args = parser.parse_args()
    if not (re.fullmatch("[a-z][a-z0-9-]{1,30}[a-z0-9]",args.attempt) and
            re.fullmatch(r"trg31[a-z0-9]+\.azurecr\.io",args.registry) and
            len(set(args.nodes)) == 2 and all(re.fullmatch("aks-[a-z0-9-]+",n) for n in args.nodes)):
        parser.error("invalid lab scope")
    if args.retry_of is not None and (args.retry_of==args.attempt or not re.fullmatch("[a-z][a-z0-9-]{1,30}[a-z0-9]",args.retry_of)):
        parser.error("invalid retry")
    if args.mode=="check":
        items=list(readers(args))
    else:
        sys.path.insert(0,str(HERE))
        from workload import render
        items=list(render(args))
    print(json.dumps(dict(apiVersion="v1",kind="List",items=items),separators=(",",":")))


if __name__=="__main__":
    main()

