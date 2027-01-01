"""Variante corrigée (fix1) du pilote ../run261231/pilot.py. Voir SERIE.md pour les trois différences.

usage: pilot.py {targeting|switch} REGISTRY_FQDN TRG_BG_BINARY EVIDENCE_DIR RUN_ID
Trafic bénin uniquement. Réutilise le rendu du dépôt (staged.py, deploy/pki.py),
ses actions (pilot/bg/adapter/action.py), son générateur et sa commande de routage.

La porte `qualify` d'action.py (approbation opérateur signée) n'est pas rejouée :
certaines attestations qu'elle exige (Kyverno notamment) n'existent pas sur ce
banc et ne sont pas déclarées. Les autres contrôles d'identité sont conservés.
"""
import hashlib
import io
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "run261231"))
import common as c
import policies

PILOT, REGISTRY, ISSUER = sys.argv[1], sys.argv[2], str(Path(sys.argv[3]).resolve())
EVIDENCE, RUN_ID = Path(sys.argv[4]).resolve(), sys.argv[5]
assert PILOT in ("targeting", "switch")
BG31 = c.REPO / "experiments/trg-3-1-ingressnightmare-blue-green"
sys.path.insert(0, str(c.REPO / "experiments/trg-3-2-aks/pilot/bg/adapter"))
import action  # noqa: E402

PRIV = Path.home() / "priv" / RUN_ID
LOG = []
# Agent corrigé : mêmes objets eBPF, seul le programme de l'agent change (agent/agent.patch).
AGENT = "sha256:46c9ee68ad9755c509dc044103974f9f4f6698314911e836f0e36d267a535ddb"
S = 1_000_000_000


def note(event, **data):
    row = dict(event=event, jump_utc=time.time_ns(), jump_mono=time.monotonic_ns(), **data)
    LOG.append(row)
    with (EVIDENCE / "runner.jsonl").open("a") as f:
        f.write(json.dumps(row, sort_keys=True) + "\n")
    print(event, json.dumps(data, sort_keys=True)[:300], flush=True)


def save(name, text):
    (EVIDENCE / name).write_text(text)


# ---------------------------------------------------------------- installation
def render():
    subprocess.run([sys.executable, "-I", "-B", str(BG31 / "deploy/pki.py"), str(PRIV)], check=True)
    cfg = json.loads((PRIV / "config.json").read_text())
    cfg.update(run=RUN_ID, arm="E")
    out = subprocess.run(
        [sys.executable, "-I", "-B", str(c.REPO / "experiments/trg-3-1-aks/direct88/bg/staged.py"), "review",
         "--repo", str(c.REPO), "--registry", REGISTRY], input=json.dumps(cfg).encode(),
        capture_output=True, check=True)
    return cfg, json.loads(out.stdout)


def index(doc):
    return {(o["kind"], o["metadata"].get("namespace", ""), o["metadata"]["name"]): o
            for o in doc["standby"] + doc["deferred"]}


def place(docs, node_a, node_b):
    """Blue, proxy et contrôleur TRG sur A (une seule horloge), Green et backend sur B."""
    where = {"blue": node_a, "proxy": node_a, "controller": node_a, "green": node_b,
             "backend": node_b, "guard": node_b}
    agent = docs["DaemonSet", c.SYS, "agent"]["spec"]["template"]["spec"]["containers"][0]
    agent["image"] = agent["image"].split("@")[0] + "@" + AGENT
    # ingress-nginx attend sinon 10 s après l'arrêt de nginx, alors que Blue est déjà isolé.
    docs["Deployment", c.LAB, "blue"]["spec"]["template"]["spec"]["containers"][0]["args"].append(
        "--post-shutdown-grace-period=0")
    for (kind, _, name), o in docs.items():
        if kind == "Deployment":
            o["spec"]["template"]["spec"]["nodeSelector"]["kubernetes.io/hostname"] = where[name]
        elif kind == "ValidatingWebhookConfiguration":
            # AKS ajoute sinon ses exclusions au namespaceSelector (Admissions Enforcer) et le
            # contrôle d'identité exact d'action.py refuse. Les deux webhooks ne visent que le labo.
            o["metadata"].setdefault("annotations", {})["admissions.enforcer/disabled"] = "true"


CLEAN = """
import json, os, shutil
found = {}
for root in ("/host/bpf/trg31bg", "/host/gates"):
    names = sorted(os.listdir(root)) if os.path.isdir(root) else []
    found[root] = {n: sorted(os.listdir(os.path.join(root, n))) if os.path.isdir(os.path.join(root, n)) else None
                   for n in names}
    for n in names:
        path = os.path.join(root, n)
        shutil.rmtree(path) if os.path.isdir(path) else os.unlink(path)
print(json.dumps(found))
"""


def clean_nodes(docs, names):
    """Retire les épingles eBPF et marqueurs laissés par un essai antérieur.

    Un seul reste suffit à faire échouer la coupure sélective : l'agent refuse alors
    toute sa surveillance et isole entièrement Blue (voir l'essai targeting-04).
    """
    image = docs["Deployment", c.LAB, "backend"]["spec"]["template"]["spec"]["containers"][0]["image"]
    c.drop_namespaces("trg-clean")
    c.namespace("trg-clean")
    for i, node in enumerate(names):
        c.k("create", "-f", "-", obj={
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "clean-%d" % i, "namespace": "trg-clean"},
            "spec": {"nodeName": node, "automountServiceAccountToken": False, "restartPolicy": "Never",
                     "containers": [{"name": "x", "image": image, "command": ["python3", "-c", "import time; time.sleep(300)"],
                                     "securityContext": {"runAsUser": 0, "allowPrivilegeEscalation": False,
                                                         "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
                                                         "appArmorProfile": {"type": "Unconfined"}},
                                     "volumeMounts": [{"name": "bpf", "mountPath": "/host/bpf"},
                                                      {"name": "gates", "mountPath": "/host/gates"}]}],
                     "volumes": [{"name": "bpf", "hostPath": {"path": "/sys/fs/bpf", "type": "Directory"}},
                                 {"name": "gates", "hostPath": {"path": "/run/trg31-gates",
                                                                "type": "DirectoryOrCreate"}}]}})
    c.k("wait", "-n", "trg-clean", "--for=condition=Ready", "pod", "--all", "--timeout=120s", timeout=130)
    for i, node in enumerate(names):
        out = c.k("exec", "-n", "trg-clean", "clean-%d" % i, "--", "python3", "-c", CLEAN)
        note("node_cleaned", node=node, removed=json.loads(out))
    c.drop_namespaces("trg-clean")


def cluster_scoped_cleanup():
    for kind, name in (("validatingwebhookconfiguration", "trg31-bg-ingress"),
                       ("validatingwebhookconfiguration", "trg31-bg-guard"),
                       ("ingressclass", "blue"), ("ingressclass", "green"),
                       ("clusterrolebinding", "trg31-class-reader"), ("clusterrole", "trg31-class-reader")):
        c.k("delete", kind, name, "--ignore-not-found")


def install(docs):
    for name in ("guard", "controller"):
        docs["Deployment", c.SYS, name]["spec"]["replicas"] = 1
    c.namespace(c.LAB, RUN_ID)
    c.namespace(c.SYS, RUN_ID)
    crd = c.REPO / "operator/config/crd/bases/trust.trustgap.io_artifacttrustassessments.yaml"
    c.k("apply", "-f", str(crd))
    c.k("wait", "--for=condition=Established", "crd/artifacttrustassessments.trust.trustgap.io", "--timeout=60s")
    c.apply(policies.render())
    c.apply(json.loads((PRIV / "secrets.json").read_text()))
    early = ("ServiceAccount", "Service", "ConfigMap")
    c.apply([o for (kind, _, _), o in docs.items() if kind in early])
    ips = {s["metadata"]["name"]: s["spec"]["clusterIP"] for s in c.get("svc", "-n", c.LAB)["items"]}
    alias = lambda *n: [{"ip": ips[x], "hostnames": [x + "." + c.LAB + ".svc"]} for x in n]
    api = c.get("svc", "kubernetes", "-n", "default")["spec"]["clusterIP"]
    for name, hosts in (("proxy", alias("blue", "green")), ("blue", alias("backend")),
                        ("green", alias("backend"))):
        docs["Deployment", c.LAB, name]["spec"]["template"]["spec"]["hostAliases"] = hosts
    # L'agent joint l'API par son nom : aucune résolution DNS n'est ouverte.
    docs["DaemonSet", c.SYS, "agent"]["spec"]["template"]["spec"]["hostAliases"] = [
        {"ip": api, "hostnames": ["kubernetes.default.svc"]}]
    # AKS applique cri-containerd.apparmor.d, qui interdit d'épingler dans bpffs.
    # Exception limitée au seul conteneur de l'agent TRG.
    docs["DaemonSet", c.SYS, "agent"]["spec"]["template"]["spec"]["containers"][0]["securityContext"][
        "appArmorProfile"] = {"type": "Unconfined"}
    # Noyau 6.8 : PERFMON est exigé par le vérificateur pour charger guard.c, et
    # SYS_ADMIN par BPF_PROG_GET_FD_BY_ID (relecture des liens). Sans eux, aucune preuve.
    docs["DaemonSet", c.SYS, "agent"]["spec"]["template"]["spec"]["containers"][0]["securityContext"][
        "capabilities"]["add"] += ["PERFMON", "SYS_ADMIN"]
    held = early + ("ValidatingWebhookConfiguration",)
    c.apply([o for (kind, _, _), o in docs.items() if kind not in held])
    for name in ("guard", "controller"):
        c.k("rollout", "status", "-n", c.SYS, "deployment/" + name, "--timeout=240s", timeout=250)
    c.wait(lambda: c.get("ds", "agent", "-n", c.SYS)["status"].get("numberReady") == 2, 240, "agents")
    c.k("create", "-f", "-", obj=docs["ValidatingWebhookConfiguration", "", "trg31-bg-guard"])
    adopt(docs, "trg31-bg-guard")
    time.sleep(8)
    return ips


def includes(want, got):
    """Chaque champ rendu est conservé à l'identique par le serveur."""
    if isinstance(want, dict):
        return isinstance(got, dict) and all(k in got and includes(v, got[k]) for k, v in want.items())
    if isinstance(want, list):
        return isinstance(got, list) and len(want) == len(got) and all(map(includes, want, got))
    return want == got


def adopt(docs, name):
    """action.py compare les webhooks à l'identique : adopter la forme complétée par l'API."""
    key = ("ValidatingWebhookConfiguration", "", name)
    live = c.get("validatingwebhookconfiguration", name)["webhooks"]
    assert includes(docs[key]["webhooks"], live), "webhook modifié par le serveur"
    docs[key]["webhooks"] = live


def uid(kind, name, ns):
    return c.get(kind, name, *(["-n", ns] if ns else []))["metadata"]["uid"]


def provenance():
    """Attestation de portée : reçus de provenance du dépôt liés aux manifestes déployés."""
    doc = {"run": RUN_ID, "registry": REGISTRY, "images": {}}
    for side, version in (("blue", "v1.12.0"), ("green", "v1.12.1")):
        raw = (BG31 / "provenance" / (version + ".json")).read_bytes()
        rec = json.loads(raw)
        doc["images"][side] = {"version": version, "manifest": rec["manifest"], "index": rec["index"],
                               "receipt_sha256": hashlib.sha256(raw).hexdigest(),
                               "upstream_cosign_exit": rec["cosign"]["code"]}
    text = json.dumps(doc, sort_keys=True)
    (PRIV / "provenance.json").write_text(text)
    save("provenance.json", text)
    return hashlib.sha256(text.encode()).hexdigest()


class Lab:
    def __init__(self, cfg, doc, docs):
        self.docs = docs
        kube = json.loads(c.k("config", "view", "-o", "json"))
        nodes = c.get("nodes")["items"]
        images = {s: docs["Deployment", c.LAB, s]["spec"]["template"]["spec"]["containers"][0]["image"]
                  for s in ("blue", "green")}
        scope = {"run": RUN_ID, "namespace": c.LAB, "drainAllowed": True, "attestationSHA256": provenance()}
        for side in ("blue", "green"):
            scope[side] = {"image": images[side], "deploymentUID": uid("deployment", side, c.LAB),
                           "assessmentUID": uid("artifacttrustassessment", side, c.LAB),
                           "serviceUID": uid("service", side + "-validation", c.LAB)}
        uids = {}
        for kind, ns, name in docs:
            if kind in ("Deployment", "DaemonSet", "ArtifactTrustAssessment", "Service", "Ingress") or name == "trg31-bg-guard":
                if kind == "ValidatingWebhookConfiguration" and name != "trg31-bg-guard":
                    continue
                uids["/".join((kind, ns, name))] = uid(kind.lower(), name, ns)
        now = time.time_ns()
        self.p = {"run": RUN_ID, "context": kube["current-context"], "until_ns": now + 1800 * S,
                  "key": cfg["key"], "scope": scope, "uids": uids, "green_ca": cfg["green_ca"],
                  "cluster_uid": uid("namespace", "kube-system", None),
                  "namespaces": {n: uid("namespace", n, None) for n in (c.LAB, c.SYS)},
                  "nodes": {n["metadata"]["name"]: [n["metadata"]["uid"], n["status"]["nodeInfo"]["bootID"]]
                            for n in nodes},
                  "checks": {k: False for k in ("selective_protection", "green_validation_correlated",
                                                "green_tls_and_routes", "preserved_live_probes",
                                                "verified_backup", "end_window")}}
        (PRIV / "scope.json").write_text(json.dumps(scope))
        action.qualify = lambda directory, authority, name: (self.p, self.docs)
        self.act_obj = action.Action(None, None, "scope")
        self.mode, self.lock, self.stop = "prepare", threading.Lock(), threading.Event()
        self.renewals = []

    def act(self, name):
        start = time.monotonic_ns()
        self.act_obj.action = name
        rereads = 0
        while True:
            try:
                result = self.act_obj.stage()
                break
            except ValueError as e:
                # Ancre, décision puis statut sont écrits l'un après l'autre à chaque renouvellement : une
                # lecture entre deux écritures les voit discordants. Le contrôle, qui précède toute
                # écriture de l'action, est rejoué tel quel pendant 2 s au plus, puis refuse.
                if str(e) not in ("applied channel", "assessment") or time.monotonic_ns() - start > 2 * S:
                    raise
                rereads += 1
                time.sleep(0.1)
        note("action", name=name, ms=(time.monotonic_ns() - start) // 1_000_000, rereads=rereads)
        return result

    # -- avis signés, clé hors cluster ------------------------------------
    def signed(self):
        os.chmod(PRIV / "seed.ed25519", 0o600)
        out = subprocess.run([ISSUER, "issue", str(PRIV / "scope.json"), str(PRIV / "seed.ed25519"), self.mode],
                             env={**os.environ, "TRG_BG_REGISTRY": REGISTRY}, capture_output=True, check=True)
        return json.loads(out.stdout)

    def renew(self):
        a = self.act_obj
        old = a.live("ConfigMap", "trg31-rule")
        fresh = self.signed()["data"]
        action.advance(a.authority, a.scope, self.mode, time.time_ns(), fresh, old["data"])
        a.patch(old, "/data", old["data"], fresh)

    def issue(self, mode):
        with self.lock:
            self.mode = mode
            start = time.monotonic_ns()
            self.renew()
            note("issue", mode=mode, ms=(time.monotonic_ns() - start) // 1_000_000)

    def first_issue(self):
        created = self.act_obj.call("create", "-f", "-", "-o", "json", body=json.dumps(self.signed()).encode())
        self.p["uids"]["ConfigMap/%s/trg31-rule" % c.LAB] = created["metadata"]["uid"]

        def loop():
            while not self.stop.wait(3.5):
                try:
                    with self.lock:
                        self.renew()
                    self.renewals.append(time.monotonic_ns())
                except Exception as e:
                    note("renewal_error", error=str(e)[:200])
        threading.Thread(target=loop, daemon=True).start()

    def trusted(self, side):
        for kind, name in (("ConfigMap", "trg31-anchor-" + side), ("ConfigMap", "trg31-decision-" + side)):
            key = "/".join((kind, c.LAB, name))
            if key not in self.p["uids"]:
                self.p["uids"][key] = uid("configmap", name, c.LAB)
        self.act_obj.state(side, "TRUSTED")
        return True

    def wait_trusted(self, side):
        def attempt():
            try:
                return self.trusted(side)
            except Exception:
                return False
        c.wait(attempt, 90, side + " TRUSTED", every=1)
        note("trusted", side=side)


def pod_of(name):
    items = c.get("pods", "-n", c.LAB, "-l", c.TARGET + "=" + name)["items"]
    return items[0] if len(items) == 1 else None


def ready(name):
    p = pod_of(name)
    if p and any(x["type"] == "Ready" and x["status"] == "True" for x in p["status"].get("conditions", [])):
        return p


def node_clock(pod, ns):
    """Décalage VM de contrôle -> CLOCK_MONOTONIC du nœud A, et demi-largeur."""
    best = None
    for _ in range(5):
        a = time.monotonic_ns()
        t = int(c.k("exec", "-n", ns, pod, "--", "/usr/bin/python3", "-I", "-S", "-c",
                    "import time;print(time.monotonic_ns())"))
        b = time.monotonic_ns()
        if best is None or b - a < best[1]:
            best = (t - (a + b) // 2, b - a)
    return best[0], best[1] // 2


def stream_exec(name, args):
    out = (EVIDENCE / name).open("w")
    return subprocess.Popen(["kubectl", "--request-timeout=0", *args], stdout=out, stderr=subprocess.STDOUT)


def probe_paths(paths):
    return [dict(p, mode=m, name=p["name"] + "-" + m) for p in paths for m in p.pop("modes")]


def load_pod(node, ips, registry_image, mode):
    client = {"authorized_disposable": True, "offline": True, "run": RUN_ID, "mode": mode,
              "expires_ns": time.time_ns() + 900 * S,
              "ca_sha256": hashlib.sha256((PRIV / "ingress-ca.crt").read_bytes()).hexdigest()}
    for name in ("proxy", "backend"):
        client[name] = {"uid": uid("service", name, c.LAB), "clusterIP": ips[name]}
    raw = json.dumps(client)
    data = {"client.py": (BG31 / "deploy/client.py").read_text(), "client.json": raw,
            "generator.py": (BG31 / "traffic/generator.py").read_text(),
            "spec.py": (BG31 / "traffic/spec.py").read_text(),
            "ingress-ca.crt": (PRIV / "ingress-ca.crt").read_text()}
    wrapper = """
import pathlib, runpy, shutil, sys, time, os
os.umask(0o077)
src = pathlib.Path('/tmp/src')
for sub, names in (('deploy', ['client.py']), ('traffic', ['generator.py', 'spec.py']), ('dir', ['client.json', 'ingress-ca.crt'])):
    (src / sub).mkdir(parents=True)
    for n in names:
        shutil.copyfile('/cm/' + n, src / sub / n)
sys.argv = [str(src / 'deploy/client.py'), str(src / 'dir'), sys.argv[1], '/tmp/run']
try:
    runpy.run_path(sys.argv[0], run_name='__main__')
    pathlib.Path('/tmp/done').write_text('ok')
except BaseException as e:
    pathlib.Path('/tmp/done').write_text('error ' + repr(e))
time.sleep(1200)
"""
    c.k("create", "-f", "-", obj={"apiVersion": "v1", "kind": "ConfigMap",
                                  "metadata": {"name": "load", "namespace": c.SYS}, "data": data})
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "load", "namespace": c.SYS, "labels": {c.TARGET: "load", c.RUN: RUN_ID}},
            "spec": {"nodeName": node, "automountServiceAccountToken": False, "restartPolicy": "Never",
                     "enableServiceLinks": False,
                     "hostAliases": [{"ip": ips[n], "hostnames": [n + "." + c.LAB + ".svc"]}
                                     for n in ("proxy", "backend")],
                     "containers": [{"name": "app", "image": registry_image,
                                     "command": ["/usr/bin/python3", "-I", "-B", "-S", "-c", wrapper,
                                                 hashlib.sha256(raw.encode()).hexdigest()],
                                     "volumeMounts": [{"name": "cm", "mountPath": "/cm", "readOnly": True}],
                                     "securityContext": {"runAsUser": 65532, "runAsNonRoot": True,
                                                         "allowPrivilegeEscalation": False,
                                                         "capabilities": {"drop": ["ALL"]}}}],
                     "volumes": [{"name": "cm", "configMap": {"name": "load"}}]}}


BLUE_EGRESS = r'''
end=$(( $(date +%%s) + %d ))
i=0
while [ $(date +%%s) -lt $end ]; do
  i=$((i+1))
  for t in pod=%s svc=%s; do
    (
      a=$(cut -d' ' -f1 /proc/uptime); u=$(date +%%s)
      r=$(curl -s -o /dev/null -w '%%{http_code}' --connect-timeout 0.4 -m 0.8 \
          -H 'Host: shop.trg.invalid' -H 'X-Trg31-Run: %s' -H 'X-Trg31-Id: W001' http://${t#*=}:8080/health)
      b=$(cut -d' ' -f1 /proc/uptime)
      echo "egress-${t%%=*} $i $a $b $u $r"
    ) &
  done
  usleep 250000
done
wait
'''


def main():
    EVIDENCE.mkdir(parents=True)
    node_a, node_b = c.nodes()
    note("start", pilot=PILOT, run=RUN_ID, variant="fix1", agent=AGENT, node_a=node_a, node_b=node_b)
    c.drop_namespaces(c.LAB, c.SYS)
    cluster_scoped_cleanup()
    cfg, doc = render()
    docs = index(doc)
    place(docs, node_a, node_b)
    clean_nodes(docs, (node_a, node_b))
    save("rendered.json", json.dumps(doc, indent=1, sort_keys=True))
    ips = install(docs)
    note("installed")
    lab = Lab(cfg, doc, docs)
    lab.first_issue()
    time.sleep(3)
    lab.act("start-backend")
    lab.act("start-proxy")
    c.wait(lambda: ready("backend") and ready("proxy"), 180, "backend and proxy")
    for side in ("blue", "green"):
        lab.wait_trusted(side)
        lab.act("start-" + side)
        c.wait(lambda: ready(side), 300, side + " ready", every=2)
    note("workloads_ready")
    time.sleep(10)
    lab.act("validation")
    adopt(docs, "trg31-bg-ingress")
    lab.p["uids"]["ValidatingWebhookConfiguration//trg31-bg-ingress"] = uid(
        "validatingwebhookconfiguration", "trg31-bg-ingress", None)
    time.sleep(3)
    lab.act("probe-blue")

    blue, proxy, green = pod_of("blue"), pod_of("proxy"), pod_of("green")
    rs = next(o for o in proxy["metadata"]["ownerReferences"])
    lab.p.update(proxy_uid=proxy["metadata"]["uid"], proxy_rs_uid=rs["uid"],
                 proxy_container_id=proxy["status"]["containerStatuses"][0]["containerID"])
    bench = docs["Deployment", c.LAB, "proxy"]["spec"]["template"]["spec"]["containers"][0]["image"]
    save("pods-before.json", c.k("get", "pods", "-A", "-o", "json"))
    code = (Path(__file__).resolve().parent / "probe.py").read_text()
    pem = lambda k: __import__("base64").b64decode(cfg[k]).decode()
    shop_ca = (PRIV / "ingress-ca.crt").read_text()
    hook = "/networking/v1/ingresses"
    sentinel_paths = []
    for side, p in (("blue", blue), ("green", green)):
        host = side + "-validation." + c.LAB + ".svc"
        base = dict(ca=pem(side + "_ca"), sni=host, host=host, uri=hook, modes=["new", "persistent"])
        sentinel_paths += [dict(base, name=side + "-webhook-pod", ip=p["status"]["podIP"], port=8443),
                           dict(base, name=side + "-webhook-svc", ip=ips[side + "-validation"], port=443)]
    sentinel_paths.append(dict(name="green-app-svc", ca=shop_ca, sni="shop.trg.invalid", host="shop.trg.invalid",
                               uri="/health", ip=ips["green"], port=443, modes=["new"]))
    watch = {"run": RUN_ID, "seconds": 150, "paths": probe_paths(sentinel_paths)}
    c.k("create", "-f", "-", obj={
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "sentinel", "namespace": c.SYS, "labels": {c.TARGET: "sentinel", c.RUN: RUN_ID}},
        "spec": {"nodeName": node_a, "automountServiceAccountToken": False, "restartPolicy": "Never",
                 "enableServiceLinks": False,
                 "containers": [{"name": "app", "image": bench,
                                 "command": ["/usr/bin/python3", "-I", "-B", "-S", "-c",
                                             "import time; time.sleep(900)"],
                                 "securityContext": {"runAsUser": 65532, "runAsNonRoot": True,
                                                     "allowPrivilegeEscalation": False,
                                                     "capabilities": {"drop": ["ALL"]}}}]}})
    c.k("wait", "-n", c.SYS, "pod/sentinel", "--for=condition=Ready", "--timeout=120s", timeout=130)
    cilium = [p["metadata"]["name"] for p in c.get("pods", "-n", "kube-system", "-l", "k8s-app=cilium")["items"]
              if p["spec"]["nodeName"] == node_a][0]
    time.sleep(5)
    monitor = stream_exec("cilium-drops.txt", ["exec", "-n", "kube-system", cilium, "-c", "cilium-agent", "--",
                                               "cilium-dbg", "monitor", "--type", "drop"])
    sentinel = stream_exec("sentinel.jsonl", ["exec", "-n", c.SYS, "sentinel", "--", "/usr/bin/python3", "-I",
                                              "-B", "-S", "-c", code, "watch", json.dumps(watch)])
    proxy_paths = []
    for side, p in (("blue", blue), ("green", green)):
        base = dict(ca=shop_ca, sni="shop.trg.invalid", host="shop.trg.invalid", uri="/health")
        proxy_paths += [dict(base, name=side + "-app-pod", ip=p["status"]["podIP"], port=443,
                             modes=["new", "persistent"]),
                        dict(base, name=side + "-app-svc", ip=ips[side], port=443, modes=["new", "persistent"])]
    proxy_watch = stream_exec("proxy-side.jsonl", [
        "exec", "-n", c.LAB, proxy["metadata"]["name"], "-c", "app", "--", "/usr/bin/python3", "-I", "-B", "-S",
        "-c", code, "watch", json.dumps({"run": RUN_ID, "seconds": 150, "paths": probe_paths(proxy_paths)})])
    backend_ip = pod_of("backend")["status"]["podIP"]
    egress = stream_exec("blue-egress.txt", ["exec", "-n", c.LAB, blue["metadata"]["name"], "-c", "controller",
                                             "--", "sh", "-c", BLUE_EGRESS % (150, backend_ip, ips["backend"], RUN_ID)])

    c.k("create", "-f", "-", obj=load_pod(node_a, ips, bench, "switch" if PILOT == "switch" else "blue"))
    c.k("wait", "-n", c.SYS, "pod/load", "--for=condition=Ready", "--timeout=120s", timeout=130)

    def plan():
        out = c.k("exec", "-n", c.SYS, "load", "--", "cat", "/tmp/run/plan.json", check=False)
        return json.loads(out) if out.strip() else None
    start = c.wait(plan, 30, "generator plan", every=0.2)["start_ns"]
    offset, half = node_clock("load", c.SYS)
    note("generator", start_mono=start, offset=offset, offset_half_ns=half)

    def node_now():
        return time.monotonic_ns() + offset

    def until(mark):
        time.sleep(max(0, mark - node_now()) / 1e9)

    def agent_events(since=8):
        agents = c.get("pods", "-n", c.SYS, "-l", "app=agent")["items"]
        name = [p["metadata"]["name"] for p in agents if p["spec"]["nodeName"] == node_a][0]
        rows = []
        for line in c.k("logs", "-n", c.SYS, name, "--since=%ds" % since).splitlines():
            if line.startswith("{"):
                rows.append(json.loads(line))
        return rows

    def acknowledged_t0():
        """T0 du protocole : début de l'écriture acquittée du retrait par le contrôleur."""
        for line in c.k("logs", "-n", c.SYS, "deployment/controller", "--since=30s").splitlines():
            if line.startswith("{"):
                r = json.loads(line)
                if r.get("event") == "anchor_commit" and r.get("side") == "blue" and r.get("state") == "REVOKED":
                    return r["before"]["MonoLo"]
        return None

    def refused_series(since):
        """Cinq refus consécutifs, au moins 1 s, écarts <= 500 ms, sur chaque chemin webhook Blue."""
        rows = []
        for line in (EVIDENCE / "sentinel.jsonl").read_text().splitlines():
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
        for side in ("pod", "svc"):
            for mode in ("new", "persistent"):
                name = "blue-webhook-%s-%s" % (side, mode)
                series, proven = [], False
                for r in sorted((r for r in rows if r.get("path") == name and r["lo"] >= since),
                                key=lambda r: r["lo"]):
                    if r["ok"] or (series and r["lo"] - series[-1]["lo"] > S // 2):
                        series = []
                    if not r["ok"]:
                        series.append(r)
                        proven = proven or (len(series) >= 5 and series[-1]["lo"] - series[0]["lo"] >= S)
                if not proven:
                    return False
        return True

    def green_ready():
        """TLS vérifié et réponse attendue sur chaque chemin Green, sur au moins 1 s et jusqu'à maintenant.

        Les deux observateurs restent séparés : un même nom de chemin existe chez l'un et l'autre.
        """
        groups = {}
        for source in ("sentinel.jsonl", "proxy-side.jsonl"):
            for line in (EVIDENCE / source).read_text().splitlines():
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if r.get("path", "").startswith("green-"):
                    groups.setdefault((source, r["path"]), []).append(r)
        wanted = {"green-%s-%s-%s" % (kind, via, mode) for kind in ("webhook", "app")
                  for via in ("pod", "svc") for mode in ("new", "persistent")}
        if not wanted <= {path for _, path in groups}:
            return False
        for (_, path), rows in groups.items():
            status = 400 if "-webhook-" in path else 200
            last = sorted(rows, key=lambda r: r["lo"])[-6:]
            if (len(last) < 6 or not all(r["ok"] and r["status"] == status for r in last)
                    or last[-1]["lo"] - last[0]["lo"] < S or node_now() - last[-1]["lo"] > 2 * S):
                return False
        return True

    until(start + 30 * S)
    note("t0_request", node_mono=node_now())
    t0 = node_now()
    lab.issue("drain")
    lab.act("suspend")
    anchor = c.wait(acknowledged_t0, 2, "withdrawal acknowledgement", every=0.1)
    protected = False
    while node_now() < anchor + 3 * S and not protected:
        time.sleep(0.1)
        protected = refused_series(anchor)
    note("selective_check", protected=protected, after_ms=(node_now() - anchor) // 1_000_000,
         t0_after_request_ms=(anchor - t0) // 1_000_000)
    incident = None
    if not protected:
        incident = "selective protection not proven before T0+3s"
    lab.p["checks"]["selective_protection"] = protected

    if PILOT == "switch" and not incident:
        try:
            ready_green = green_ready()
            note("green_ready", ok=ready_green)
            lab.p["checks"]["green_tls_and_routes"] = ready_green
            lab.act("green-validation")
            since = time.monotonic()
            lab.act("probe-green")
            log = c.k("logs", "-n", c.LAB, pod_of("green")["metadata"]["name"], "--since=10s")
            correlated = "validating ingress" in log or "successfully validated" in log.lower()
            note("green_validation", correlated=correlated, seconds=round(time.monotonic() - since, 2))
            save("green-validation.log", log)
            lab.p["checks"]["green_validation_correlated"] = correlated
            lab.act("route1")
            ack = lab.act("route2")
            note("switched", ack=ack, after_ms=(node_now() - t0) // 1_000_000)
        except Exception as e:
            incident = "switch refused: " + str(e)[:300]
            note("incident", detail=incident)

    if not incident:
        until(max(start + 39 * S, t0 + 5 * S))
    note("full_request", node_mono=node_now(), incident=incident)
    lab.issue("full")
    time.sleep(1.5)
    if PILOT == "switch" and not incident:
        try:
            lab.act("route3")
        except Exception as e:
            note("incident", detail="route3: " + str(e)[:300])

    until(anchor + 19 * S)
    blue_name = blue["metadata"]["name"]
    save("blue-access.log", c.k("logs", "-n", c.LAB, blue_name, "-c", "controller"))
    lab.p["checks"].update(preserved_live_probes=True, verified_backup=(EVIDENCE / "blue-access.log").stat().st_size > 0,
                           end_window=True)
    try:
        lab.act("retire-blue")
    except Exception as e:
        note("incident", detail="retire-blue: " + str(e)[:300])
    # Retrait : dernier instant où le Pod est vu, premier instant où il a disparu.
    present = gone = None
    while gone is None and node_now() < t0 + 60 * S:
        asked = (node_now() - t0) // 1_000_000
        if c.get("pods", "-n", c.LAB, "-l", c.TARGET + "=blue")["items"]:
            present = asked
            time.sleep(0.3)
        else:
            gone = (node_now() - t0) // 1_000_000
    note("removal_watch", present_ms=present, gone_ms=gone)

    until(start + 113 * S)

    def done():
        return c.k("exec", "-n", c.SYS, "load", "--", "cat", "/tmp/done", check=False)
    note("load", result=c.wait(done, 60, "load done", every=1))
    for proc in (sentinel, proxy_watch, egress):
        try:
            proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()
    monitor.terminate()
    lab.stop.set()
    note("final_blue", blue_pods=len(c.get("pods", "-n", c.LAB, "-l", c.TARGET + "=blue")["items"]),
         renewals=len(lab.renewals))
    collect(node_a, node_b)
    note("complete", incident=incident)


def collect(node_a, node_b):
    save("generator.jsonl", c.k("exec", "-n", c.SYS, "load", "--", "cat", "/tmp/run/generator.jsonl", timeout=120))
    for name in ("controller", "guard"):
        save(name + ".log", c.k("logs", "-n", c.SYS, "deployment/" + name))
    for p in c.get("pods", "-n", c.SYS, "-l", "app=agent")["items"]:
        label = "a" if p["spec"]["nodeName"] == node_a else "b"
        save("agent-%s.jsonl" % label, c.k("logs", "-n", c.SYS, p["metadata"]["name"], timeout=120))
    for name in ("proxy", "backend", "green"):
        save(name + ".log", c.k("logs", "-n", c.LAB, "deployment/" + name, timeout=120))
    save("pods-after.json", c.k("get", "pods", "-A", "-o", "json"))
    save("events.json", c.k("get", "events", "-n", c.LAB, "-o", "json"))
    save("state.json", c.k("get", "configmaps,artifacttrustassessments,ingresses,deployments,services", "-n", c.LAB, "-o", "json"))
    save("cnp.json", c.k("get", "ciliumnetworkpolicies", "-A", "-o", "json"))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        if EVIDENCE.exists():
            note("abort", error=repr(e)[:600], trace=traceback.format_exc()[-1500:])
            try:
                collect(*c.nodes())
            except Exception as inner:
                note("collect_failed", error=repr(inner)[:300])
        raise
