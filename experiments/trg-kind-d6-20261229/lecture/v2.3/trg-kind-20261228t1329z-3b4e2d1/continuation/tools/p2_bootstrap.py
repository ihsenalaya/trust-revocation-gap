"""One-shot setup ONLY after the isolated kind target's creation and ID registration."""
import hashlib
import json
import os
import re
import tempfile
import urllib.request
from src import lab, p2_evidence as ev, p2_replay as offline
from src.p2 import require
from src.p5_source import stamp
from tools import p2_images

VERSION = "1.20.6"
CHART = "f7039072dc5b78e038aa6327deb37f6e74f9a0a659b9a2113e9616aab750d46a"
HELM = "/usr/local/bin/helm"
HELM_VERSION = "v3.18.6+gb76a950"
NODES = {offline.NAME+"-"+k for k in ("control-plane","worker","worker2")}
SYSTEM = {"kube-system","local-path-storage","default","kube-public","kube-node-lease"}


def check_target():
    require(os.getenv("TRG_LANE")=="p2" and getattr(lab,"LANE",None)=="p2" and
            lab.C==offline.CAMPAIGN and lab.NAME==offline.NAME and lab.CTX=="kind-"+offline.NAME
            and lab.ROOT==offline.ROOT and lab.ID_FILE.is_file() and
            lab.ID_FILE.resolve()==lab.ID_FILE, "wrong or missing P2 identity")
    lab.identity()
    ids = json.loads(lab.ID_FILE.read_bytes())
    require(set(ids)==NODES|{"system_uid"} and len(set(ids.values()))==4 and
            all(re.fullmatch("[a-f0-9]{64}",ids[k]) for k in NODES), "wrong kind ownership")
    require(lab.get("ns","kube-system")["metadata"]["uid"]==ids["system_uid"], "wrong API")
    return ids


def verify_render(render):
    text = render.decode()
    images = [line.split(":",1)[1].strip().strip('"').strip("'") for line in text.splitlines()
              if line.strip().startswith("image:")]
    require(set(images)=={ev.AGENT,ev.OPERATOR} and re.search(r"(?m)^kind: DaemonSet\s*$",text)
            and re.search(r"(?m)^\s+enable-hubble:\s*[\"']?true[\"']?\s*$",text),
            "unexpected chart images or Hubble configuration")


def rendered_namespaces(render):
    """The pinned chart may create a namespace for TLS policy secrets. Never infer it."""
    names = []
    for doc in re.split(r"(?m)^---[ \t]*$", render.decode()):
        if not re.search(r"(?m)^kind: Namespace[ \t]*$",doc):
            continue
        found = re.findall(r"(?m)^  name: *[\"']?([a-z0-9-]+)[\"']?[ \t]*$",doc)
        require(found==["cilium-secrets"], "unexpected Helm namespace")
        names.extend(found)
    require(names in ([],["cilium-secrets"]), "duplicate Helm namespace")
    return names


def namespace_uids(items, rendered, system_uid):
    """Validate the full set and ownership metadata without reading any secrets."""
    require(rendered in ([],["cilium-secrets"]), "unexpected Helm namespace inventory")
    uids = {}
    for item in items:
        m = item["metadata"]
        name, uid = m["name"], m["uid"]
        require(item.get("kind","Namespace")=="Namespace" and item["status"]["phase"]=="Active" and
                not m.get("deletionTimestamp") and name not in uids and isinstance(uid,str)
                and uid and uid not in uids.values(), "inactive or ambiguous namespace")
        if name in rendered:
            labels, annotations = m.get("labels",{}),m.get("annotations",{})
            require(labels.get("app.kubernetes.io/part-of")=="cilium" and
                    labels.get("helm.sh/chart")=="cilium-"+VERSION and
                    labels.get("app.kubernetes.io/managed-by")=="Helm" and
                    annotations.get("meta.helm.sh/release-name")=="cilium" and
                    annotations.get("meta.helm.sh/release-namespace")=="kube-system",
                    "unexpected Helm owner")
        uids[name] = uid
    require(set(uids)==SYSTEM|set(rendered) and uids["kube-system"]==system_uid,
            "namespace set or control UID mismatch")
    return uids


def verify_namespaces(items, system_uid):
    """After lab.identity(), enforce the exact namespace set in preflight and teardown."""
    require(lab.LANE=="p2" and lab.NAME==offline.NAME and lab.C==offline.CAMPAIGN,
            "wrong P2 lane")
    path = lab.ROOT/"inventory/p2-bootstrap.jsonl"
    require(path.is_file() and path.resolve()==path and path.stat().st_nlink==1, "missing ownership")
    rows = [json.loads(row) for row in path.read_bytes().splitlines()]
    require([r["stage"] for r in rows]==["install","ownership","complete"],
            "incomplete P2 installation")
    install, owner, _ = rows
    require(install["chart_sha256"]==CHART and install["version"]==VERSION and
            install["values_sha256"]==hashlib.sha256((lab.ROOT/"manifests/p2-cilium.yaml").read_bytes()).hexdigest()
            and install["system_uid"]==system_uid and install["campaign"]==lab.C
            and install["lane"]=="p2", "installation provenance mismatch")
    actual = namespace_uids(items,install["rendered_namespaces"],system_uid)
    require(actual==owner["namespace_uids"], "namespace UID changed")
    return actual


def check_empty(ids):
    require({n["metadata"]["name"] for n in lab.get("nodes")["items"]}==NODES, "nodes")
    namespaces = lab.get("ns")["items"]
    existing = {n["metadata"]["name"]:n["metadata"]["uid"] for n in namespaces}
    require(len(existing)==len(namespaces) and set(existing)<=SYSTEM and
            existing.get("kube-system")==ids["system_uid"], "foreign namespace")
    require(not lab.get("crds")["items"] and not lab.get("networkpolicies","-A")["items"],
            "existing extension or policy")
    ds = lab.get("daemonsets","-A")["items"]
    require([(r["metadata"]["namespace"],r["metadata"]["name"]) for r in ds]==
            [("kube-system","kube-proxy")], "existing CNI or unexpected daemon")
    expected = ("kube-apiserver-","etcd-","kube-controller-manager-","kube-scheduler-",
                "kube-proxy-","coredns-","local-path-provisioner-")
    require(all(p["metadata"]["namespace"] in ("kube-system","local-path-storage") and
                p["metadata"]["name"].startswith(expected) for p in lab.get("pods","-A")["items"]),
            "unexpected workload")
    for node in sorted(NODES):
        names = lab.cmd(["docker","exec",ids[node],"ls","-A","/etc/cni/net.d"]).splitlines()
        require(not any(n.endswith((b".conf",b".conflist",b".json")) for n in names),
                "CNI already configured")
    return existing


def preload(ids):
    lock = json.loads(p2_images.LOCK.read_bytes())
    records = []
    for worker,role in (("worker","target"),("worker","other"),("worker2","other")):
        require(check_target()==ids,"identity changed")
        lab.check_space()
        node = offline.NAME+"-"+worker
        ref = p2_images.verified(lock,role)["artifact_ref"]
        base = ["docker","exec",ids[node],"crictl"]
        lab.cmd(base+["pull",ref],timeout=180)
        image = json.loads(lab.cmd(base+["inspecti",ref]))["status"]
        require(ref in image["repoDigests"], "missing CRI repository digest")
        checked = p2_images.verified(lock,role,image["id"])
        records.append(dict(worker=worker,role=role,oci=checked))
    return records


def bootstrap():
    os.umask(0o077)
    ids = check_target()
    free, _ = lab.check_space()
    require(free>=8192,"reserve at least 8 GiB for P2 after creating kind nodes")
    check_empty(ids)
    helm = lab.cmd([HELM,"version","--short"]).decode().strip()
    require(helm==HELM_VERSION,"unexpected Helm version")
    values = lab.ROOT/"manifests/p2-cilium.yaml"
    require(values.is_file() and values.resolve()==values,"invalid chart values path")
    path = lab.ROOT/"inventory/p2-bootstrap.jsonl"
    require(not path.exists() and path.resolve()==path,"already attempted P2 installation")
    with urllib.request.urlopen("https://helm.cilium.io/cilium-"+VERSION+".tgz",timeout=30) as resp:
        require(resp.geturl().startswith("https://"),"chart transport")
        raw = resp.read(16*1024*1024)
    require(hashlib.sha256(raw).hexdigest()==CHART,"wrong chart digest")
    with tempfile.NamedTemporaryFile(dir=lab.ROOT/"tmp",suffix=".tgz",prefix="p2-") as tmp:
        tmp.write(raw)
        tmp.flush()
        args = ["cilium",tmp.name,"--namespace","kube-system","--values",str(values),
                "--kube-context",lab.CTX,"--kubeconfig",str(lab.KCFG)]
        render = lab.cmd([HELM,"template",*args,"--kube-version","1.35.0"],timeout=30)
        verify_render(render)
        expected = rendered_namespaces(render)
        del render
        require(check_target()==ids and lab.check_space()[0]>=8192,"drift before install")
        previous = check_empty(ids)
        lab.write(path,dict(stage="install",at=stamp(),version=VERSION,helm=helm,
            campaign=lab.C,lane=lab.LANE,rendered_namespaces=expected,
            chart_sha256=CHART,values_sha256=hashlib.sha256(values.read_bytes()).hexdigest(),
            system_uid=ids["system_uid"],agent=ev.AGENT,operator=ev.OPERATOR))
        lab.cmd([HELM,"install",*args,"--wait","--timeout","6m"],timeout=390)
    require(check_target()==ids,"identity changed")
    uids = namespace_uids(lab.get("namespaces")["items"],expected,ids["system_uid"])
    require(all(uids[k]==uid for k,uid in previous.items()), "namespace replaced during install")
    lab.write(path,dict(stage="ownership",at=stamp(),namespace_uids=uids))
    lab.validate_nodes(lab.get("nodes")["items"])
    pod_list = lab.get("pods","-n","kube-system","-l","k8s-app=cilium")["items"]
    require(len(pod_list)==3 and {p["spec"]["nodeName"] for p in pod_list}==NODES,"Cilium agents")
    probes = []
    for pod in pod_list:
        agent = pod["metadata"]["name"]
        [c] = [c for c in pod["spec"]["containers"] if c["name"]=="cilium-agent"]
        require(c["image"]==ev.AGENT,"wrong agent image")
        prefix = ["-n","kube-system","exec",agent,"-c","cilium-agent","--"]
        lab.k(*prefix,"cilium-dbg","status","--brief")
        lab.k(*prefix,"hubble","status")
        cli = lab.k(*prefix,"hubble","version").decode().splitlines()[0]
        probes.append(dict(uid=pod["metadata"]["uid"],node=pod["spec"]["nodeName"],
                           hubble_cli=cli[:100],status="ok"))
    images = preload(ids)
    lab.write(path,dict(stage="complete",at=stamp(),agents=probes,images=images))
    print("P2 bootstrap complete. Traffic pilots pending.")


if __name__=="__main__":
    bootstrap()
