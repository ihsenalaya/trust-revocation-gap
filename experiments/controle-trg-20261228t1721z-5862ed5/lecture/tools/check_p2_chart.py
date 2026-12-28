"""Contrôle du rendu local de Cilium. Aucune commande d'installation ou d'accès au cluster."""
import argparse
import ast
import collections
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.request

sys.dont_write_bytecode=True
A=Path(__file__).resolve().parents[1]
R=A.parent/"trg-kind-20261228t1329z-3b4e2d1"
C=A/"v2.1"/R.name/"continuation"
URL="https://helm.cilium.io/cilium-1.20.6.tgz"
DIGEST="f7039072dc5b78e038aa6327deb37f6e74f9a0a659b9a2113e9616aab750d46a"
COORDS=("tools/p2_bootstrap.py","manifests/p2-cilium.yaml","manifests/p2-kind.yaml",
        "manifests/p2-plan.jsonl","src/p2.py","src/p2_evidence.py","src/p2_replay.py","src/p2_live.py")


def check(ok,why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    proto=json.loads((R/"protocol.yaml").read_bytes())
    original=R/"continuation"
    refs={}
    for rel in COORDS:
        ref,shadow=original/rel,C/rel
        check(ref==ref.resolve() and shadow==shadow.resolve(),"lien inattendu")
        digest=sha(ref.read_bytes())
        check(digest==proto["inputs"][rel],"source historique modifiée")
        actual=sha(shadow.read_bytes())
        check(rel==COORDS[0] or actual==digest,"dérive de la mesure P2")
        refs[rel]=dict(reference_sha256=digest,current_sha256=actual)
    os.environ["TRG_LANE"]="p2"
    sys.path.insert(0,str(C))
    from tools import p2_bootstrap as current
    check(Path(current.__file__).resolve()==C/COORDS[0],"version de reprise")
    spec=importlib.util.spec_from_file_location("reference_p2_bootstrap",original/COORDS[0])
    old=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    for x in (current,old):
        check((x.HELM,x.HELM_VERSION,x.VERSION,x.CHART)==
              ("/usr/local/bin/helm","v3.18.6+gb76a950","1.20.6",DIGEST),"versions")
    return current,old,refs,proto["p2"]


def run(cmd,env,stdin=b""):
    proc=subprocess.run(cmd,input=stdin,capture_output=True,timeout=40,env=env,cwd=env["HOME"])
    check(proc.returncode==0,"échec de la commande hors ligne")
    return proc.stdout


def yaml(data,env):
    # Le parseur système s'exécute séparément de Python 3.12. Aucun corps Secret n'est transmis.
    code="""import json,sys,yaml
docs=[]
for d in yaml.safe_load_all(sys.stdin):
    if not d: continue
    if d.get("kind")=="Secret":
        d={k:v for k,v in d.items() if k not in ("data","stringData")}
    docs.append(d)
json.dump(docs,sys.stdout,sort_keys=True,separators=(',',':'),allow_nan=False)
"""
    return run(["/usr/bin/python3","-I","-B","-c",code],env,data)


def expect(docs,kind,name):
    [item]=[d for d in docs if d["kind"]==kind and d["metadata"]["name"]==name]
    return item


def verbs(rbac,group,resource):
    return sorted({v for r in rbac["rules"] if group in r["apiGroups"] and resource in r["resources"]
                   for v in r["verbs"]})


def inspect(docs,kind,boot):
    roles=[n["role"] for n in kind["nodes"]]
    check(roles==["control-plane","worker","worker"] and kind["networking"]["disableDefaultCNI"] is True
          and kind["name"]==boot.lab.NAME,"cible kind")
    agents=expect(docs,"DaemonSet","cilium")
    operator=expect(docs,"Deployment","cilium-operator")
    check([d["kind"] for d in docs if d["kind"] in ("DaemonSet","Deployment","StatefulSet","Job")]==
          ["DaemonSet","Deployment"],"charge inattendue")
    check(all(d["metadata"].get("namespace")=="kube-system" for d in (agents,operator)), "namespace")
    spec=agents["spec"]["template"]["spec"]
    check(spec["nodeSelector"]=={"kubernetes.io/os":"linux"} and
          {"operator":"Exists"} in spec["tolerations"] and
          agents["spec"]["selector"]["matchLabels"]=={"k8s-app":"cilium"} and
          spec["serviceAccountName"]=="cilium","sélection des agents")
    anti=spec["affinity"]["podAntiAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
    check(any(a["topologyKey"]=="kubernetes.io/hostname" and a["labelSelector"]==
              agents["spec"]["selector"] for a in anti),"anti-affinité")
    [c]=spec["containers"]
    [op]=operator["spec"]["template"]["spec"]["containers"]
    check(c["name"]=="cilium-agent" and c["image"]==boot.ev.AGENT and
          all(t["image"]==boot.ev.AGENT for t in spec["initContainers"]) and
          operator["spec"]["replicas"]==1 and op["name"]=="cilium-operator" and
          op["image"]==boot.ev.OPERATOR,"images ou répliques")
    cfg=expect(docs,"ConfigMap","cilium-config")["data"]
    flags={"enable-policy":"default","enable-k8s-networkpolicy":"true","enable-hubble":"true",
           "hubble-network-policy-correlation-enabled":"true","kube-proxy-replacement":"false",
           "bpf-events-policy-verdict-enabled":"true","bpf-events-drop-enabled":"true",
           "bpf-events-trace-enabled":"true","enable-l7-proxy":"false","ipam":"kubernetes",
           "hubble-disable-tls":"false","policy-deny-response":"none"}
    check(all(cfg.get(k)==v for k,v in flags.items()),"configuration des verdicts")
    svc=expect(docs,"Service","hubble-peer")["spec"]
    check(cfg["hubble-socket-path"].endswith("/hubble.sock") and svc.get("type","ClusterIP")=="ClusterIP"
          and cfg.get("hubble-listen-address")==":4244" and svc["ports"][0]["targetPort"]==4244,
          "transport Hubble")
    check(not any(d["kind"] in ("NetworkPolicy","CiliumNetworkPolicy","CiliumClusterwideNetworkPolicy")
                  for d in docs),"politique initiale")
    agent_rbac=expect(docs,"ClusterRole","cilium")
    operator_rbac=expect(docs,"ClusterRole","cilium-operator")
    role=expect(boot.lab.resources("trg-control"),"Role","trg")
    perms={"agent_networkpolicies":verbs(agent_rbac,"networking.k8s.io","networkpolicies"),
           "agent_secrets_cluster":verbs(agent_rbac,"","secrets"),
           "cilium_operator_secrets_cluster":verbs(operator_rbac,"","secrets"),
           "trg_networkpolicies":verbs(role,"networking.k8s.io","networkpolicies"),
           "trg_pods":verbs(role,"","pods"),"trg_secrets":verbs(role,"","secrets")}
    check(perms["agent_networkpolicies"]==["get","list","watch"] and
          perms["trg_networkpolicies"]==["create"] and "patch" in perms["trg_pods"]
          and not perms["trg_secrets"],"rôle inattendu")
    return dict(expected_linux_agents=len(roles),expected_operators=1,
        agent_image=c["image"],operator_image=op["image"],init_containers=len(spec["initContainers"]),
        flags=flags,hubble_peer="ClusterIP_TLS",local_socket=True,generated_policies=0,
        kinds=dict(collections.Counter(d["kind"] for d in docs)),permissions=perms)


def old_guard(rel):
    tree=ast.parse((R/"continuation"/rel).read_bytes())
    [call]=[x for x in ast.walk(tree) if isinstance(x,ast.Call) and len(x.args)==2 and
            isinstance(x.args[1],ast.Constant) and x.args[1].value=="unknown namespace"]
    [values]=[ast.literal_eval(x) for x in ast.walk(call) if isinstance(x,ast.Set)]
    return values


def guard_calls(rel):
    tree=ast.parse((C/rel).read_bytes())
    return any(isinstance(c,ast.Call) and (getattr(c.func,"id","")=="verify_namespaces" or
               getattr(c.func,"attr","")=="verify_namespaces") for c in ast.walk(tree))


def audit(cached):
    boot,old,refs,plan=sources()
    slots=[json.loads(line) for line in (C/COORDS[3]).read_bytes().splitlines()]
    check(len(slots)==len(plan)==40 and all(boot.offline.check_plan(t)==s for t,s in zip(plan,slots)),
          "ordre des essais")
    cells=collections.Counter(s["arm"]+"_"+s["placement"] for s in slots)
    check(cells=={"quarantine_inter":15,"quarantine_intra":15,"control_inter":5,"control_intra":5},
          "équilibre du plan")
    if cached:
        cache=A/"tmp/p2-chart-audit.tgz"
        check(cache.resolve()==cache and cache.is_file(),"archive absente")
        raw=cache.read_bytes()
    else:
        with urllib.request.urlopen(URL,timeout=30) as resp:
            check(resp.geturl().startswith("https://"),"transport")
            raw=resp.read(16*1024*1024)
    check(sha(raw)==DIGEST,"empreinte du chart")
    with tempfile.TemporaryDirectory(dir=A/"tmp",prefix="p2-helm-") as tmp:
        base=Path(tmp)
        cfg=str(base/"empty.conf")
        env=dict(HOME=tmp,KUBECONFIG=cfg,TMPDIR=tmp,PATH="/usr/local/bin:/usr/bin:/bin",
                 HELM_CACHE_HOME=str(base/"cache"),HELM_CONFIG_HOME=str(base/"config"),
                 HELM_DATA_HOME=str(base/"data"))
        helm=run([boot.HELM,"version","--short"],env).decode().strip()
        check(helm==boot.HELM_VERSION,"version Helm")
        archive=base/"cilium-1.20.6.tgz"
        archive.write_bytes(raw)
        kind=json.loads(yaml((C/COORDS[2]).read_bytes(),env))[0]
        renders=[]
        for candidate in (old,boot):
            args=["cilium",str(archive),"--namespace","kube-system","--values",str(C/COORDS[1]),
                  "--kube-context",boot.lab.CTX,"--kubeconfig",cfg]
            rendered=run([candidate.HELM,"template",*args,"--kube-version","1.35.0"],env)
            candidate.verify_render(rendered)
            wanted=boot.rendered_namespaces(rendered)
            projection=yaml(rendered,env)
            docs=json.loads(projection)
            check(wanted==[d["metadata"]["name"] for d in docs if d["kind"]=="Namespace"],
                  "inventaire des namespaces")
            renders.append(dict(raw_sha256=sha(rendered),bytes=len(rendered),
                                without_secret_data_sha256=sha(projection)))
            del rendered
    check(renders[0]["without_secret_data_sha256"]==renders[1]["without_secret_data_sha256"],
          "différence hors certificats")
    guards={}
    for rel in ("src/lab.py","tools/teardown.py"):
        allow=old_guard(rel)
        check(allow==boot.SYSTEM and set(wanted)-allow=={"cilium-secrets"},"écart non reproduit")
        guards[rel]=dict(reference_allows_rendered_namespace=False,version_21_invokes_check=guard_calls(rel))
    inspect_result=inspect(docs,kind,boot)
    return dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),method="helm_template_only",
                chart_url=URL,chart_size=len(raw),chart_sha256=sha(raw),helm=helm,
                kube_version="1.35.0",chart_version=boot.VERSION,rendered_namespaces=wanted,
                reference=renders[0],version_21=renders[1],equivalent_without_secret_data=True,
                reference_guards=guards,inputs=refs,plan=dict(cells=dict(cells),pilots=[slots[0],slots[3]]),
                details=inspect_result,agents_observed=None,verdicts_observed=None,
                cluster_access=False,installation=False,qualification="not_run")


if __name__=="__main__":
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cached",action="store_true",help="utiliser uniquement l'archive privée vérifiée")
    parser.add_argument("--save",action="store_true",help="créer checks/chart.json sans écraser sa version antérieure")
    args=parser.parse_args()
    result=audit(args.cached)
    if args.save:
        dest=A/"checks/chart.json"
        check(dest.resolve()==dest,"destination liée")
        with dest.open("x",encoding="utf-8") as f:
            json.dump(result,f,ensure_ascii=False,indent=2,sort_keys=True)
            f.write("\n")
        print(result["version_21"]["without_secret_data_sha256"])
    else:
        print(json.dumps(result,sort_keys=True,ensure_ascii=False))
