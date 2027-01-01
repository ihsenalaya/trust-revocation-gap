"""CiliumNetworkPolicies du banc IngressNightmare. Rendu seul, aucun appel au cluster.

Flux autorisés (tout le reste est refusé par défaut dans les deux namespaces) :
  load -> proxy:8443, load -> backend:8080
  proxy -> blue|green:443
  blue|green -> backend:8080, blue|green -> API Kubernetes
  konnectivity-agent (serveur d'API) -> blue|green:8443 et guard:8443
  sentinel -> blue|green:8443, sentinel -> green:443
  guard, controller, agent -> API Kubernetes
"""
import json
import sys

LAB, SYS = "trg31-bg", "trg31-bg-system"
TARGET = "trg31.io/target"
NSKEY = "k8s:io.kubernetes.pod.namespace"
# IMDS et WireServer Azure : refus explicite, prioritaire sur toute autorisation.
CLOUD = ["169.254.169.254/32", "168.63.129.16/32"]
SIDES = ["blue", "green"]


def sel(*roles, ns=None):
    out = {}
    if ns:
        out["matchLabels"] = {NSKEY: ns}
    out["matchExpressions"] = [{"key": "k8s:" + TARGET, "operator": "In", "values": list(roles)}]
    return out


def role(labels_key, *names, ns):
    return {"matchLabels": {NSKEY: ns}, "matchExpressions": [
        {"key": "k8s:" + labels_key, "operator": "In", "values": list(names)}]}


def tcp(*ports):
    return [{"ports": [{"port": str(p), "protocol": "TCP"} for p in ports]}]


def to(peer, *ports):
    return {"toEndpoints": [peer], "toPorts": tcp(*ports)}


def frm(peer, *ports):
    return {"fromEndpoints": [peer], "toPorts": tcp(*ports)}


API = {"toEntities": ["kube-apiserver"]}
KONNECTIVITY = {"matchLabels": {NSKEY: "kube-system", "k8s:app": "konnectivity-agent"}}


def policy(ns, name, selector, ingress=None, egress=None, **extra):
    spec = {"endpointSelector": selector}
    if ingress is not None:
        spec["ingress"] = ingress
    if egress is not None:
        spec["egress"] = egress
    spec.update(extra)
    return {"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
            "metadata": {"name": name, "namespace": ns}, "spec": spec}


def render():
    lab = lambda *r: sel(*r, ns=LAB)
    sys_ = lambda *r: role(TARGET, *r, ns=SYS)
    out = []
    for ns in (LAB, SYS):
        # Règle vide : active le refus par défaut sans rien autoriser.
        out.append(policy(ns, "default-deny", {}, ingress=[{}], egress=[{}]))
        out.append(policy(ns, "deny-cloud-endpoints", {},
                          egressDeny=[{"toCIDR": CLOUD}],
                          enableDefaultDeny={"egress": False, "ingress": False}))
    out += [
        policy(LAB, "colors", sel(*SIDES),
               ingress=[frm(lab("proxy"), 443), frm(KONNECTIVITY, 8443), frm(sys_("sentinel"), 8443)],
               egress=[to(lab("backend"), 8080), API]),
        policy(LAB, "green-sentinel", sel("green"), ingress=[frm(sys_("sentinel"), 443)]),
        # Aucun trafic depuis l'hôte vers les contrôleurs, aucune sortie vers un nœud.
        policy(LAB, "colors-deny-nodes", sel(*SIDES),
               egressDeny=[{"toEntities": ["host", "remote-node"]}],
               ingressDeny=[{"fromEntities": ["host", "remote-node"]}],
               enableDefaultDeny={"egress": False, "ingress": False}),
        policy(LAB, "proxy", sel("proxy"), ingress=[frm(sys_("load"), 8443)],
               egress=[to(lab(*SIDES), 443)]),
        policy(LAB, "backend", sel("backend"),
               ingress=[frm(lab(*SIDES), 8080), frm(sys_("load"), 8080)]),
        policy(SYS, "load", sel("load"), egress=[to(lab("proxy"), 8443), to(lab("backend"), 8080)]),
        policy(SYS, "sentinel", sel("sentinel"),
               egress=[to(lab(*SIDES), 8443), to(lab("green"), 443)]),
        policy(SYS, "guard", {"matchLabels": {"app.kubernetes.io/name": "guard"}},
               ingress=[frm(KONNECTIVITY, 8443)], egress=[API]),
        policy(SYS, "controller", {"matchLabels": {"app.kubernetes.io/name": "controller"}}, egress=[API]),
        policy(SYS, "agent", {"matchLabels": {"app": "agent"}}, egress=[API]),
    ]
    return out


if __name__ == "__main__":
    json.dump({"apiVersion": "v1", "kind": "List", "items": render()}, sys.stdout, indent=1)
