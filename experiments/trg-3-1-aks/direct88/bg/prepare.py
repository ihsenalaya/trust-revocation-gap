"""Only inert defaults and test Pods. No credentials, RBAC grants or ingress controllers."""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
ROOT=Path(__file__).resolve().parent
LAB="trg31-bg"
SYS="trg31-bg-system"
RUN="trg31.io/run"
ROLE="trg31.io/target"
MARK="trg31.io/isolation-probe"
PIN="/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824"
SA="bg-zero-rights"
NET="networking.k8s.io/v1"


def need(ok,key):
    if not ok:
        raise ValueError(key)


def hash_value(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def scope(a):
    need(re.fullmatch("[a-z][a-z0-9-]{1,28}[a-z0-9]",a.run),"run")
    need(re.fullmatch(r"trg31[a-z0-9]+[.]azurecr[.]io",a.registry),"registry")
    need(len(a.nodes)==len(set(a.nodes))==2 and all(re.fullmatch("aks-[a-z0-9-]+",i) for i in a.nodes),"nodes")


def item(a,kind,ns,name,**extra):
    m={"name":name,"labels":{RUN:a.run}}
    if ns:
        m["namespace"]=ns
    return dict(apiVersion=NET if kind=="NetworkPolicy" else "v1",kind=kind,metadata=m,**extra)


def match(a,role):
    return {RUN:a.run,ROLE:role}


def peer(a,role,ns=LAB):
    return {"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":ns}},
            "podSelector":{"matchLabels":match(a,role)}}


def traffic(direction,peers,ports):
    return {direction:peers,"ports":[dict(protocol="TCP",port=p) for p in ports]}


def policy(a,ns,name,select,ingress=(),egress=()):
    return item(a,"NetworkPolicy",ns,name,spec=dict(podSelector={"matchLabels":select} if select else {},
                policyTypes=["Ingress","Egress"],ingress=list(ingress),egress=list(egress)))


def fence(a):
    for ns in (LAB,SYS):
        yield item(a,"Namespace",None,ns)
        yield policy(a,ns,"bg-default-deny",{})
        yield item(a,"ServiceAccount",ns,SA,automountServiceAccountToken=False)
    for side in ("blue","green"):
        yield policy(a,LAB,"bg-"+side+"-backend",match(a,side),
          egress=[traffic("to",[peer(a,"backend")],[8080])])
    yield policy(a,LAB,"bg-backend",match(a,"backend"),ingress=[
        traffic("from",[peer(a,"blue"),peer(a,"green")],[8080])])
    yield policy(a,LAB,"bg-probe-backend",match(a,"backend"),ingress=[
        traffic("from",[peer(a,"probe-witness")],[8080,8081])])
    yield policy(a,SYS,"bg-probe-cross",match(a,"probe-cross"),
          ingress=[traffic("from",[peer(a,"probe-witness")],[8080])])
    yield policy(a,LAB,"bg-probe-witness",match(a,"probe-witness"),egress=[
        traffic("to",[peer(a,"backend")],[8080,8081]),traffic("to",[peer(a,"probe-cross",SYS)],[8080])])


def pod(a,role,bindings=None):
    ns=SYS if role=="cross" else LAB
    key={"sink":"backend","witness":"probe-witness","cross":"probe-cross"}.get(role,role)
    meta={**match(a,key),MARK:role}
    node=a.nodes[int(role in ("cross","green","witness"))]
    spec={"automountServiceAccountToken":False,"serviceAccountName":SA,"enableServiceLinks":False,
          "restartPolicy":"Never","nodeSelector":{"kubernetes.io/hostname":node,"kubernetes.io/os":"linux","kubernetes.io/arch":"amd64"},
          "terminationGracePeriodSeconds":1,"activeDeadlineSeconds":450 if not bindings else 60,
          "securityContext":{"seccompProfile":{"type":"RuntimeDefault"},"runAsUser":65532,"runAsGroup":65532,"runAsNonRoot":True}}
    config={"run":a.run,"role":role,**(bindings or {})}
    ctr={"name":"probe","image":a.registry+PIN,"imagePullPolicy":"IfNotPresent",
        "securityContext":{"readOnlyRootFilesystem":True,"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}},
        "command":["python3","-I","-B","-S","-c",(ROOT/"wire.py").read_text(encoding="utf-8")],
        "env":[{"name":"SCOPE","value":json.dumps(config,separators=(",",":"))}],
        "resources":{"requests":{"cpu":"10m","memory":"32Mi"},"limits":{"cpu":"250m","memory":"96Mi"}}}
    if not bindings:
        ctr["readinessProbe"]={"exec":{"command":["python3","-I","-S","-B","-c",
              "import socket; socket.create_connection(('127.0.0.1',8080),1).close()"]},
              "periodSeconds":5,"timeoutSeconds":2}
    spec["containers"]=[ctr]
    v=item(a,"Pod",ns,"bg-"+role,spec=spec)
    v["metadata"]["labels"]=meta
    return v


def bind(a,rows):
    need(isinstance(rows,list) and len(rows)==2,"servers")
    proof={}
    ips={}
    for role in ("sink","cross"):
        expected=pod(a,role)
        row,=[r for r in rows if r["metadata"]["name"]==expected["metadata"]["name"]]
        m,s,t=row["metadata"],row["spec"],row["status"]
        ctr,=s["containers"]
        st,=t["containerStatuses"]
        need(m["namespace"]==expected["metadata"]["namespace"] and all(m["labels"].get(k)==v
            for k,v in expected["metadata"]["labels"].items()) and m["uid"] and not m.get("deletionTimestamp"),"owner")
        need(s["nodeName"]==expected["spec"]["nodeSelector"]["kubernetes.io/hostname"] and s["serviceAccountName"]==SA
             and not s["automountServiceAccountToken"] and not s.get("hostNetwork") and not s.get("volumes")
             and not s.get("initContainers") and not s.get("ephemeralContainers") and t["phase"]=="Running"
             and st["ready"] and st["restartCount"]==0 and st["imageID"] and st["containerID"],"runtime")
        need(all(ctr[k]==expected["spec"]["containers"][0][k] for k in ("image","command","env")),"workload")
        ip=ipaddress.IPv4Address(t["podIP"])
        need(ip.is_private and not (ip.is_link_local or ip.is_loopback or ip.is_unspecified or ip.is_multicast),"address")
        ips[role]=str(ip)
        proof[role]=[role,str(ip),m["uid"],st["containerID"],st["imageID"],s["nodeName"]]
    need(len(set(ips.values()))==2 and len({v[2] for v in proof.values()})==2,"ambiguous")
    return dict(ips,binding=hash_value(proof))


def main():
    arg=argparse.ArgumentParser()
    arg.add_argument("stage",choices=["fence","probe","clients"])
    arg.add_argument("--nodes",nargs=2,required=True)
    arg.add_argument("--registry",required=True)
    arg.add_argument("--run",required=True)
    a=arg.parse_args()
    scope(a)
    if a.stage=="fence":
        items=list(fence(a))
    elif a.stage=="probe":
        items=[pod(a,k) for k in ("sink","cross")]
    else:
        bound=bind(a,json.loads(sys.stdin.buffer.read()))
        items=[pod(a,k,bound) for k in ("blue","green","witness")]
    print(json.dumps(dict(apiVersion="v1",kind="List",items=items),separators=(",",":")))


if __name__=="__main__":
    main()

