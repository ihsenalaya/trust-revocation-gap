"""Audit only. Helm template on the pinned local tgz, no installation or kube client."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import yaml

PIN="4e2525e10b8af7fa97efd5af31c91ecb1611be6cd5a91a642e9c30a03641f06b"
TLS="nv32-api-tls"
OPTIONS=("controller.replicas=1,manager.enabled=false,cve.scanner.enabled=false,"
         "cve.updater.enabled=false,cve.adapter.enabled=false,controller.apisvc.type=ClusterIP,"
         "containerd.enabled=true,leastPrivilege=true,autoGenerateCert=false,"
         "controller.certificate.secret="+TLS+",controller.certificate.keyFile=tls.key,"
         "controller.certificate.pemFile=tls.crt")


def check(chart,diagnostic=False):
    if hashlib.sha256(chart.read_bytes()).hexdigest()!=PIN:
        raise ValueError("chart_pin")
    args=["helm","template","nv32",str(chart.resolve()),"--namespace","neuvector",
          "--kube-version","1.35.0","--set",OPTIONS]
    if diagnostic:
        args+=["--set","rbac=false,crdwebhook.enabled=false,crdwebhooksvc.enabled=false"]
    proc=subprocess.run(args,capture_output=True,timeout=30)
    if proc.returncode:
        raise ValueError("helm_template")
    docs=[x for x in yaml.safe_load_all(proc.stdout) if x]
    n=Counter(x["kind"] for x in docs)
    service,=[x["spec"] for x in docs if x["kind"]=="Service" and
              x["metadata"]["name"]=="neuvector-svc-controller-api"]
    ctrl,=[x["spec"]["template"]["spec"] for x in docs if x["kind"]=="Deployment"]
    agent,=[x["spec"]["template"]["spec"] for x in docs if x["kind"]=="DaemonSet"]
    port,=service["ports"]
    if (service.get("type")!="ClusterIP" or service.get("externalIPs")
        or service["selector"]!={"app":"neuvector-controller-pod"}
        or port["port"]!=10443 or port.get("targetPort",10443)!=10443
        or port["protocol"]!="TCP"):
        raise ValueError("api_target")
    cert,=[v for v in ctrl["volumes"] if v.get("secret",{}).get("secretName")==TLS]
    mounts={v["mountPath"]:v["subPath"] for v in ctrl["containers"][0]["volumeMounts"]
            if v["name"]==cert["name"] and v.get("readOnly") is True}
    if mounts!={"/etc/neuvector/certs/ssl-cert.pem":"tls.crt","/etc/neuvector/certs/ssl-cert.key":"tls.key"}:
        raise ValueError("tls_mounts")
    cluster_writes=sorted({resource for x in docs if x["kind"]=="ClusterRole" for rule in x["rules"]
                           if set(rule["verbs"])-{"get","list","watch"} for resource in rule.get("resources",[])})
    return dict(chart_sha256=PIN,mode="diagnostic" if diagnostic else "baseline",
                cluster_roles=n["ClusterRole"],cluster_bindings=n["ClusterRoleBinding"],
                crds=n["CustomResourceDefinition"],cluster_writes=cluster_writes,
                privileged=agent["containers"][0]["securityContext"].get("privileged",False),
                host_pid=agent.get("hostPID",False),tls_secret_mount_verified=True,
                runtime_certificate_verified=False,install_attempted=False)


if __name__=="__main__":
    if len(sys.argv)!=2:
        raise SystemExit("offline.py core-2.12.0.tgz")
    print(json.dumps([check(Path(sys.argv[1]),d) for d in (False,True)],sort_keys=True,indent=2))
