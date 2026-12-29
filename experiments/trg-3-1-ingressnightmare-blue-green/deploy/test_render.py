# SPDX-License-Identifier: Apache-2.0
"""Offline rendering properties and mutation tests. No API, file output, sockets or CLI."""
import base64
import copy
import datetime
import functools
import json
from pathlib import Path
import runpy
import unittest

HERE = Path(__file__).resolve().parent
R = runpy.run_path(str(HERE/"render.py"))
NS, SYS, LABEL = R["NS"], R["SYS"], R["LABEL"]
render, web = R["render"], R["web"]


@functools.lru_cache(maxsize=1)
def certificates():
    # Keep ephemeral test certificates in memory, never serialize a key.
    pki = runpy.run_path(str(HERE/"pki.py"))
    now = datetime.datetime.now(datetime.timezone.utc)
    result = {}
    for side in ("guard","blue","green"):
        cert = pki["certificate"](now,"TRG31 laboratory "+side)[1]
        result[side+"_ca"] = pki["b64"](cert.public_bytes(pki["ser"].Encoding.PEM))
    return result


def fixture(arm="E"):
    d = dict(arm=arm,run="test-31",blue=R["BLUE"],green=R["GREEN"],
             key=base64.b64encode(bytes(range(1,33))).decode(), **certificates())
    for name,value in (("agent","1"),("control","2"),("bench","3")):
        d[name]="registry.invalid/lab/"+name+"@sha256:"+value*64
    return d


def check(ok):
    if not ok:
        raise ValueError("unexpected resource contract")


def index(docs):
    objects={}
    global_kinds={"Namespace","ClusterRole","ClusterRoleBinding","IngressClass","ValidatingWebhookConfiguration"}
    for d in docs:
        m=d["metadata"]
        ns=m.get("namespace")
        check((ns is None if d["kind"] in global_kinds else ns in {NS,SYS}))
        key=d["kind"],ns,m["name"]
        check(key not in objects)
        objects[key]=d
    return objects


def values(container):
    entries=container.get("env",[])
    result={x["name"]:x.get("value",x.get("valueFrom")) for x in entries}
    check(len(result)==len(entries))
    return result


def audit(c,docs):
    objects=index(docs)

    def get(kind,name,ns=NS):
        return objects[kind,ns,name]

    def workload(name,ns=NS,kind="Deployment"):
        return get(kind,name,ns)["spec"]["template"]["spec"]

    def ctr(name,ns=NS,kind="Deployment"):
        return workload(name,ns,kind)["containers"][0]

    for (kind,ns,name),d in objects.items():
        check(kind!="Secret" and d["metadata"]["labels"]["trg31.io/run"]==c["run"])
        if kind in {"RoleBinding","ClusterRoleBinding"}:
            ref=d["roleRef"]
            check(ref["apiGroup"]==R["RBAC"] and ref["kind"]==kind.removesuffix("Binding"))
            get(ref["kind"],ref["name"],ns)
            for x in d["subjects"]:
                check(x["kind"]=="ServiceAccount")
                get("ServiceAccount",x["name"],x["namespace"])
        if kind in {"ClusterRole","Role"}:
            for rule in d["rules"]:
                for k in ("verbs","resources","apiGroups"):
                    check(rule[k] and "*" not in rule[k])
                if name in {"trg31-agent","trg31-guard","trg31-class-reader"}:
                    check(set(rule["verbs"])<={"get","list","watch"})
                    check("secrets" not in rule["resources"])
        if kind not in {"Deployment","DaemonSet"}:
            continue
        spec=d["spec"]
        tmpl=spec["template"]
        check(spec["selector"]["matchLabels"].items()<=tmpl["metadata"]["labels"].items())
        s=tmpl["spec"]
        get("ServiceAccount",s["serviceAccountName"],ns)
        check(s["serviceAccountName"]==name and len(s["containers"])==1)
        check({"trg31.io/disposable":"true","kubernetes.io/os":"linux","kubernetes.io/arch":"amd64"}.items()<=s["nodeSelector"].items())
        if kind=="DaemonSet":
            check(spec["updateStrategy"]=={"type":"OnDelete"})
        check(not any(s.get(k) for k in ("hostNetwork","hostIPC","hostPID")))
        vol=s.get("volumes",[])
        volumes={v["name"]:v for v in vol}
        check(len(volumes)==len(vol))
        for container in s["containers"]+s.get("initContainers",[]):
            check(container["imagePullPolicy"]=="Never" and "@sha256:" in container["image"])
            sec=container["securityContext"]
            check(not sec.get("privileged") and sec["allowPrivilegeEscalation"] is False)
            for mount in container.get("volumeMounts",[]):
                v=volumes[mount["name"]]
                if "hostPath" in v:
                    check(name=="agent" or (name=="blue" and container["name"]=="trg31-gate" and mount["readOnly"]))
        if ns==NS:
            check(spec["replicas"]==0 and spec["selector"]["matchLabels"]=={LABEL:name})
            check(s["automountServiceAccountToken"]==(name in {"blue","green"}))
            check(len(s.get("initContainers",[]))==int(name=="blue"))
            check(s["nodeSelector"]["trg31.io/disposable"]=="true")

    ds=workload("agent",SYS,"DaemonSet")
    check(ds["nodeSelector"]["trg31.io/disposable"]=="true")
    check(ds.get("automountServiceAccountToken",True) is True)
    ds_ctr=ctr("agent",SYS,"DaemonSet")
    check(ds_ctr["image"]==c["agent"] and ds_ctr["command"]==["/trg-agent"] and ds_ctr["args"]==["run"])
    check(set(ds_ctr["securityContext"]["capabilities"]["add"])=={"BPF","NET_ADMIN"})
    cfg=values(ds_ctr)
    required=dict(TRG_BG_BACKEND=c["arm"],TRG31_NAMESPACE=NS,TRG31_WORKLOAD="blue",
                  TRG31_ASSESSMENT="blue",TRG31_IMAGE=c["blue"],TRG31_GATE_IMAGE=c["control"],
                  TRG31_BENCH_IMAGE=c["bench"])
    check(required.items()<=cfg.items() and cfg["TRG31_NODE"]["fieldRef"]["fieldPath"]=="spec.nodeName")
    volumes={v["name"]:v["hostPath"]["path"] for v in ds["volumes"]}
    check({(volumes[m["name"]],m["mountPath"],m["readOnly"]) for m in ds_ctr["volumeMounts"]}==
          {("/sys/fs/cgroup","/host/cgroup",True),("/sys/fs/bpf","/sys/fs/bpf",False),
           ("/run/trg31-gates","/gates",False)})
    watch=[r for r in get("Role","trg31-agent")["rules"] if "watch" in r["verbs"]]
    check(watch==[dict(apiGroups=[""],resources=["configmaps"],verbs=["watch"],resourceNames=["trg31-anchor-blue"])])
    init=workload("blue")["initContainers"][0]
    check(init==R["gate"](c))
    for k in ["guard","controller"]:
        x=ctr(k,SYS)
        check(workload(k,SYS)["automountServiceAccountToken"] is True)
        check(x["image"]==c["control"] and x["command"]==["/trg-bg"])
        check(x["args"]==(["webhook"] if k=="guard" else ["controller"]))
        v=values(x)
        check(v["TRG_BG_BACKEND"]==c["arm"] and v["TRG_BG_NAMESPACE"]==NS and v["TRG_BG_RUN"]==c["run"])
        check(v["TRG_BG_BLUE"]==c["blue"] and v["TRG_BG_GREEN"]==c["green"] and v["TRG_BG_PUBLIC_KEY"]==c["key"])
    for k in ("blue","green"):
        x=ctr(k)
        check(x["name"]=="controller" and x["image"]==c[k])
        flags=[f for f in x["args"] if f.startswith("--validating-webhook")]
        check(sorted(flags)==sorted(["--validating-webhook=:8443","--validating-webhook-certificate=/usr/local/certificates/cert","--validating-webhook-key=/usr/local/certificates/key"]))
        check("--watch-namespace="+NS in x["args"])
        cls=get("IngressClass",k,None)["spec"]["controller"]
        check("--controller-class="+cls in x["args"] and cls=="trg31.test/"+k)
        ata=get("ArtifactTrustAssessment",k)["spec"]
        check(ata["artifactRef"]==c[k] and ata["workload"]==dict(kind="Deployment",namespace=NS,name=k))
        ing=get("Ingress",k)["spec"]
        check(ing["ingressClassName"]==k and ing["tls"][0]["secretName"]==k+"-tls")
        check(ing["rules"][0]["http"]["paths"][0]["backend"]["service"]==dict(name="backend",port=dict(number=8080)))
    for k in ("proxy","backend"):
        x=ctr(k)
        check(x["name"]=="app" and x["image"]==c["bench"])
        expected="stable" if k=="proxy" else k
        check(x["command"]+x.get("args",[])==["/usr/bin/python3","-I","-B","-S","/opt/bg/traffic/serve.py","pod",expected])
        check(values(x)["TRG31_BG_RUN"]==c["run"])
    proxy=workload("proxy")
    dirs={v["name"] for v in proxy["volumes"] if "emptyDir" in v}
    writable={(m["name"],m["mountPath"]) for m in ctr("proxy")["volumeMounts"] if not m.get("readOnly")}
    check(dirs=={"cmd","acks"} and writable=={("cmd","/routing/commands"),("acks","/routing/acks")})
    check(get("Service","suspend-validation")["spec"]["selector"]=={LABEL:"never"})
    for name,k,port,target in (("blue","blue",443,443),("green","green",443,443),
                               ("blue-validation","blue",443,8443),("green-validation","green",443,8443),
                               ("proxy","proxy",443,8443),("backend","backend",8080,8080)):
        s=get("Service",name)["spec"]
        check(s["type"]=="ClusterIP" and s["selector"]=={LABEL:k} and len(s["ports"])==1)
        p=s["ports"][0]
        check((p["port"],p["targetPort"],p["protocol"])==(port,target,"TCP"))
    for name,side,ns,path in (("trg31-bg-guard","guard",SYS,"/validate"),
                             ("trg31-bg-ingress","blue",NS,"/networking/v1/ingresses")):
        h=get("ValidatingWebhookConfiguration",name,None)["webhooks"][0]
        check(h["failurePolicy"]=="Fail" and h["sideEffects"]=="None")
        check(h["namespaceSelector"]=={"matchLabels":{"kubernetes.io/metadata.name":NS}})
        check(h["clientConfig"]["caBundle"]==c[side+"_ca"])
        svc=h["clientConfig"]["service"]
        check(svc==dict(name="guard" if side=="guard" else side+"-validation",namespace=ns,port=443,path=path))
        check(get("Service",svc["name"],ns)["spec"]["ports"][0]["targetPort"]==8443)
    return objects


class Renderer(unittest.TestCase):
    def test_isolated_arms(self):
        for arm in ("R","E"):
            c=fixture(arm)
            docs=render(c)
            objects=audit(c,docs)
            self.assertEqual(len(objects),46)
            self.assertEqual(docs,render(c))
            self.assertEqual(docs,json.loads(json.dumps(docs)))
            self.assertNotIn("PRIVATE KEY",str(docs))
            self.assertNotIn(("ConfigMap",NS,"trg31-rule"),objects)
            self.assertNotIn(("ConfigMap",NS,"trg31-anchor-blue"),objects)

    def test_stages(self):
        c=fixture()
        for stage in ("blue","suspend","green"):
            h=web(c,stage)["webhooks"][0]
            self.assertEqual(h["failurePolicy"],"Fail")
            self.assertEqual(h["clientConfig"]["service"],dict(name=stage+"-validation",
                             namespace=NS,port=443,path="/networking/v1/ingresses"))
            self.assertEqual(h["clientConfig"]["caBundle"],c["green_ca" if stage=="green" else "blue_ca"])
            self.assertEqual(h["rules"][0]["operations"],["CREATE","UPDATE"])
            self.assertEqual(h["rules"][0]["resources"],["ingresses"])
        for stage in ("","Blue","bypass","default","never","proxy"):
            with self.assertRaises(ValueError):
                web(c,stage)

    def reject_all(self,config):
        with self.assertRaises(ValueError):
            render(config)
        for stage in ("blue","suspend","green"):
            with self.assertRaises(ValueError):
                web(config,stage)

    def test_ca_policy(self):
        c=fixture()
        for key in ("blue_ca","green_ca","guard_ca"):
            for bad in ("","???",base64.b64encode(b"not PEM").decode(),
                        base64.b64encode(base64.b64decode(c[key])*2).decode()):
                with self.subTest(key=key):
                    self.reject_all(dict(c,**{key:bad}))
        self.reject_all(dict(c,blue_ca=c["green_ca"]))
        self.reject_all(dict(c,green_ca=c["guard_ca"]))

    def test_no_extra_bundle_data(self):
        c=fixture()
        extra=base64.b64encode(base64.b64decode(c["blue_ca"])+b"extra\n").decode()
        self.reject_all(dict(c,blue_ca=extra))

    def test_run_and_scope(self):
        c=fixture()
        for run in ("x-", "-bad", "", "a"*61, "BAD", "one.two", "user/path"):
            self.reject_all(dict(c,run=run))
        for arm in ("C","A","r","unknown",""):
            self.reject_all(dict(c,arm=arm))
        for key in ("","s",base64.b64encode(bytes(33)).decode()):
            self.reject_all(dict(c,key=key))

    def test_artifacts(self):
        c=fixture()
        self.reject_all(dict(c,blue=c["green"],green=c["blue"]))
        for key in ("blue","green","agent","bench","control"):
            for bad in ("image:latest","image@sha256:0123","../image@sha256:"+"0"*64):
                self.reject_all(dict(c,**{key:bad}))
        self.reject_all(dict(c,bench=c["agent"]))
        self.reject_all(dict(c,agent="other.invalid/image@"+c["control"].split("@")[1]))

    def test_mutated_rbac(self):
        c=fixture()
        for mutation in ("write","watch","subject","all","guard","unknown"):
            docs=render(c)
            o=index(docs)
            rules=o["Role",NS,"trg31-agent"]["rules"]
            if mutation=="write":
                rules[0]["verbs"].append("delete")
            elif mutation=="watch":
                rules[-1].pop("resourceNames")
            elif mutation=="subject":
                o["RoleBinding",NS,"trg31-controller"]["subjects"][0]["namespace"]=NS
            elif mutation=="all":
                rules[1]["resources"]=["*"]
            elif mutation=="guard":
                o["Role",NS,"trg31-guard"]["rules"][0]["verbs"].append("update")
            else:
                docs.append(copy.deepcopy(docs[0]))
            with self.subTest(mutation=mutation),self.assertRaises((ValueError,KeyError)):
                audit(c,docs)

    def test_mutated_daemon(self):
        c=fixture()
        for mutation in ("mode","target","duplicate","read","uid","strategy","gate","selector","net","node"):
            docs=render(c)
            o=index(docs)
            spec=o["DaemonSet",SYS,"agent"]["spec"]
            pod=spec["template"]["spec"]
            app=pod["containers"][0]
            if mutation=="mode":
                app["env"][0]["value"]="R"
            elif mutation=="target":
                next(x for x in app["env"] if x["name"]=="TRG31_WORKLOAD")["value"]="green"
            elif mutation=="duplicate":
                app["env"].append(app["env"][0])
            elif mutation=="read":
                next(x for x in app["volumeMounts"] if x["name"]=="cg")["readOnly"]=False
            elif mutation=="uid":
                pod["serviceAccountName"]="controller"
            elif mutation=="strategy":
                spec["updateStrategy"]["type"]="RollingUpdate"
            elif mutation=="gate":
                pod["volumes"][0]["hostPath"]["path"]="/foreign"
            elif mutation=="selector":
                spec["selector"]["matchLabels"]={"app":"foreign"}
            elif mutation=="net":
                pod["hostNetwork"]=True
            elif mutation=="node":
                pod["nodeSelector"]["kubernetes.io/arch"]="arm64"
            with self.subTest(mutation=mutation),self.assertRaises((ValueError,KeyError)):
                audit(c,docs)

    def test_mutated_traffic(self):
        c=fixture()
        for mutation in ("channel","gate","green","side","publish","tls","route","credentials","suspend","port"):
            docs=render(c)
            o=index(docs)
            blue=o["Deployment",NS,"blue"]["spec"]["template"]["spec"]
            if mutation=="channel":
                o["Deployment",NS,"proxy"]["spec"]["template"]["spec"]["volumes"][1]={"name":"cmd","configMap":{"name":"cmd"}}
            elif mutation=="gate":
                blue["containers"][0]["volumeMounts"].append(dict(name="gate",mountPath="/foreign",readOnly=True))
            elif mutation=="green":
                o["Deployment",NS,"green"]["spec"]["template"]["spec"]["initContainers"]=blue["initContainers"]
            elif mutation=="side":
                o["Service",NS,"blue-validation"]["spec"]["selector"][LABEL]="green"
            elif mutation=="publish":
                o["Deployment",NS,"blue"]["spec"]["replicas"]=1
            elif mutation=="tls":
                o["ValidatingWebhookConfiguration",None,"trg31-bg-guard"]["webhooks"][0]["failurePolicy"]="Ignore"
            elif mutation=="route":
                o["Ingress",NS,"green"]["spec"]["ingressClassName"]="blue"
            elif mutation=="credentials":
                o["Deployment",NS,"backend"]["spec"]["template"]["spec"]["automountServiceAccountToken"]=True
            elif mutation=="suspend":
                o["Service",NS,"suspend-validation"]["spec"]["selector"][LABEL]="blue"
            elif mutation=="port":
                o["Service",NS,"blue"]["spec"]["ports"][0]["targetPort"]=8443
            with self.subTest(mutation=mutation),self.assertRaises((ValueError,KeyError)):
                audit(c,docs)


if __name__=="__main__":
    unittest.main()
