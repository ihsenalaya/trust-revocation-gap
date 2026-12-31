"""Offline, digest-bound projection of core-2.12.0. No Helm release or cluster calls."""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
import yaml

NS="trg32-nv"
LABEL="trg31.io/nv-install"
CTRL="neuvector-controller-pod"
AGENT="neuvector-enforcer-pod"
SERVICE="neuvector-svc-controller-api"
RBAC="rbac.authorization.k8s.io/v1"
PIN="4e2525e10b8af7fa97efd5af31c91ecb1611be6cd5a91a642e9c30a03641f06b"
IMAGES={
    "controller":"sha256:75400c1b81358778790519d3ff84cbf104a15585fdb46f2bcab4d95e4b5d57cd",
    "enforcer":"sha256:5cbbdb95eb24cf6189bc767946e94e1615cd441bc4dfc031eafb72a4db5a50c0",
}
def need(x,msg):
    if not x:
        raise ValueError(msg)

def load(opt):
    need(hashlib.sha256(opt.chart.read_bytes()).hexdigest()==PIN,"chart")
    settings=dict(leastPrivilege=True,registry=opt.registry,tag="5.7.0",autoGenerateCert=False,
        internal=dict(autoGenerateCert=False,autoRotateCert=False),containerd=dict(enabled=True),
        manager=dict(enabled=False),cve={k:dict(enabled=False) for k in ("adapter","scanner","updater")},
        crdwebhook=dict(enabled=False),crdwebhooksvc=dict(enabled=False))
    for role,digest in IMAGES.items():
        settings[role]=dict(image=dict(repository="trg/neuvector/"+role,hash=digest),
            internal=dict(certificate=dict(secret="nv32-internal")))
    settings["controller"].update(replicas=1,apisvc=dict(type="ClusterIP"),
        certificate=dict(secret="nv32-api-tls",keyFile="tls.key",pemFile="tls.crt"))
    args=["helm","template",NS,str(opt.chart.resolve()),"--namespace",NS,"--kube-version",opt.kube_version,"-f","-"]
    proc=subprocess.run(args,input=json.dumps(settings).encode(),capture_output=True,timeout=30)
    need(not proc.returncode,"helm")
    docs=[o for o in yaml.safe_load_all(proc.stdout) if o]
    keep={("Deployment",CTRL),("DaemonSet",AGENT),("Service",SERVICE),("Service","neuvector-svc-controller"),
          ("ServiceAccount","controller"),("ServiceAccount","enforcer")}
    selected=[d for d in docs if (d["kind"],d["metadata"]["name"]) in keep]
    need(len(selected)==len(keep) and {(x["kind"],x["metadata"]["name"]) for x in selected}==keep,"shape")
    return selected

def build(opt):
    need(re.fullmatch(r"[a-z0-9]{5,50}\.azurecr\.io",opt.registry),"registry")
    need(len(set(opt.nodes))==len(opt.nodes)==2 and all(re.fullmatch("[a-z0-9][-a-z0-9]{0,62}",n) for n in opt.nodes),"nodes")
    need(re.fullmatch("nv32-[a-z0-9]{8}",opt.run) and re.fullmatch(r"1\.\d+\.\d+",opt.kube_version),"identifiers")
    nets=[]
    for addr in opt.api_ip:
        ip=ipaddress.IPv4Address(addr)
        need(any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")),"private api")
        nets.append({"ipBlock":{"cidr":str(ip)+"/32"}})
    need(1<=len(nets)<=4,"API addresses")
    tag={LABEL:opt.run}
    def obj(kind,name,version="v1",scope=True,**kw):
        md={"name":name,"labels":tag}
        if scope:md["namespace"]=NS
        return dict(kind=kind,apiVersion=version,metadata=md,**kw)
    result=[obj("Namespace",NS,scope=False)]
    workload=[]
    docs=load(opt)
    for o in docs:
        kind=o["kind"]
        name=o["metadata"]["name"]
        need(o["metadata"]["namespace"]==NS,"namespace")
        o["metadata"].setdefault("labels",{}).update(tag)
        if kind=="ServiceAccount":
            if name=="enforcer":o["automountServiceAccountToken"]=False
            result.append(o)
            continue
        if kind=="Service":
            s=o["spec"]
            need(s.get("type","ClusterIP")=="ClusterIP" and not s.get("externalIPs")
                 and s["selector"]=={"app":CTRL},"service")
            if name==SERVICE:
                p,=s["ports"]
                need(p["protocol"]=="TCP" and p["port"]==p.get("targetPort",10443)==10443,"https")
            result.append(o)
            continue
        tpl=o["spec"]["template"]
        tpl["metadata"]["labels"].update(tag)
        p=tpl["spec"]
        role="controller" if kind=="Deployment" else "enforcer"
        c,=p["containers"]
        need(not p.get("initContainers") and not p.get("hostNetwork") and not p.get("hostIPC")
             and p["serviceAccountName"]==role and c["name"]==name
             and c["image"]==opt.registry+"/trg/neuvector/"+role+"@"+IMAGES[role],"workload")
        p["nodeSelector"]={"kubernetes.io/os":"linux","kubernetes.io/arch":"amd64"}
        p["affinity"]={"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{
          "nodeSelectorTerms":[{"matchFields":[dict(key="metadata.name",operator="In",values=opt.nodes)]}]}}}
        p["tolerations"]=[]
        mounts={v["mountPath"]:v for v in c["volumeMounts"] if v.get("readOnly")}
        need(all("/etc/neuvector/certs/internal/"+s in mounts for s in ("cert.pem","cert.key","ca.cert")),"mtls")
        if role=="controller":
            need(o["spec"]["replicas"]==1 and not c["securityContext"].get("privileged") and not p.get("hostPID")
                and not any("hostPath" in v for v in p["volumes"]),"controller")
            need(mounts["/etc/neuvector/certs/ssl-cert.pem"]["subPath"]=="tls.crt"
                and mounts["/etc/neuvector/certs/ssl-cert.key"]["subPath"]=="tls.key","tls")
            o["spec"]["strategy"]={"type":"Recreate"}
        else:
            need(p["hostPID"] and c["securityContext"]["privileged"] and "/lib/modules" in mounts,"agent")
            p["automountServiceAccountToken"]=False
            debug,=[v for v in p["volumes"] if v["name"]=="nv-debug"]
            debug.pop("hostPath")
            debug["emptyDir"]={"sizeLimit":"32Mi"}
            need([v["hostPath"]["path"] for v in p["volumes"] if "hostPath" in v]==["/lib/modules"],"host_paths")
        workload.append(o)
    verbs=["get","list","watch"]
    rules=[dict(apiGroups=[""],resources=["nodes","pods","namespaces","services","endpoints"],verbs=verbs),
           dict(apiGroups=["apps"],resources=["deployments","replicasets","daemonsets","statefulsets"],verbs=verbs),
           dict(apiGroups=["rbac.authorization.k8s.io"],resources=["roles","rolebindings","clusterroles","clusterrolebindings"],verbs=verbs)]
    local=[dict(apiGroups=[""],resources=["secrets"],verbs=["get"],resourceNames=["neuvector-bootstrap-secret"])]
    for kind,key,scope,r in [("Role","nv32-secret",True,local),("ClusterRole","trg32-nv-reader",False,rules)]:
        result.extend([obj(kind,key,RBAC,scope,rules=r),
            obj(kind+"Binding",key,RBAC,scope,subjects=[dict(kind="ServiceAccount",namespace=NS,name="controller")],
                roleRef=dict(apiGroup=RBAC.split("/")[0],kind=kind,name=key))])
    peer=dict(podSelector=dict(matchLabels=tag))
    bridge=dict(podSelector=dict(matchLabels={LABEL:opt.run,"app":"nv32-bridge"}))
    ctl=dict(podSelector=dict(matchLabels={LABEL:opt.run,"app":CTRL}))
    dns=dict(namespaceSelector=dict(matchLabels={"kubernetes.io/metadata.name":"kube-system"}),
             podSelector=dict(matchLabels={"k8s-app":"kube-dns"}))
    def ports(*ns):
        return [dict(port=n,protocol="TCP") for n in ns]
    def policy(name,sel,ingress,egress):
        return obj("NetworkPolicy",name,"networking.k8s.io/v1",spec=dict(podSelector=sel,
                   policyTypes=["Ingress","Egress"],ingress=ingress,egress=egress))
    internal=ports(18300,18301,18400,18401)+[dict(port=18301,protocol="UDP")]
    inside=dict(matchLabels=tag,matchExpressions=[dict(key="app",operator="In",values=[CTRL,AGENT])])
    members=dict(podSelector=inside)
    result+=[
      policy("nv32-deny",{ },[],[]),
      policy("nv32-dns",peer["podSelector"],[],[{"to":[dns],"ports":ports(53)+[dict(port=53,protocol="UDP")]}]),
      policy("nv32-members",inside,[{"from":[members],"ports":internal}],[{"to":[members],"ports":internal}]),
      policy("nv32-controller",ctl["podSelector"],[{"from":[bridge],"ports":ports(10443)}],[{"to":nets,"ports":ports(443)}]),
      policy("nv32-bridge",bridge["podSelector"],[],[{"to":[ctl],"ports":ports(10443)}])]
    result.extend(sorted(workload,key=lambda x:x["kind"],reverse=True))
    return dict(apiVersion="v1",kind="List",items=result)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("chart",type=Path)
    p.add_argument("--registry",required=True)
    p.add_argument("--api-ip",nargs="+",required=True)
    p.add_argument("--nodes",nargs=2,required=True)
    p.add_argument("--run",required=True)
    p.add_argument("--kube-version",required=True)
    print(json.dumps(build(p.parse_args()),sort_keys=True,separators=(",",":")))
