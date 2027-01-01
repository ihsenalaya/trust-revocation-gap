"""Vérification de l'isolation avec l'image bénigne du banc, avant toute image historique.

usage: isolation.py REGISTRY WITNESS_IP:PORT OUT.json
WITNESS_IP est une machine du VNet hors cluster : elle tient lieu de destination
externe, sans viser aucune cible publique. Aucun octet n'est envoyé à IMDS.
"""
import json
import sys

import common as c
import policies

BENCH = "/trg/bg-bench@sha256:2783749d9f8a84c24438b3d3f6df694606dbb24a4119b8ecbc681efa311c061d"
ROLES = {"blue": (c.LAB, 0, [443, 8443]), "green": (c.LAB, 1, [443, 8443]),
         "proxy": (c.LAB, 0, [8443]), "backend": (c.LAB, 1, [8080, 8081]),
         "load": (c.SYS, 0, []), "sentinel": (c.SYS, 0, []), "open-control": ("trg-control", 0, [9000])}
ALLOWED = {"blue": {"backend:8080", "api:443"}, "green": {"backend:8080", "api:443"},
           "proxy": {"blue:443", "green:443"}, "load": {"proxy:8443", "backend:8080"},
           "sentinel": {"blue:8443", "green:8443", "green:443"}, "backend": set()}
# Témoin positif sans politique : ces destinations sont réellement ouvertes.
CONTROL_OPEN = {"imds:80", "wireserver:80", "witness", "node-b:10250", "api:443", "open-control:9000"}


def pod(registry, role, ns, node, ports, code):
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "iso-" + role, "namespace": ns,
                         "labels": {c.TARGET: role, "trg32.io/probe": "isolation"}},
            "spec": {"nodeName": node, "automountServiceAccountToken": False, "restartPolicy": "Never",
                     "enableServiceLinks": False, "activeDeadlineSeconds": 600,
                     "containers": [{"name": "probe", "image": registry + BENCH,
                                     "command": ["/usr/bin/python3", "-I", "-B", "-S", "-c", code,
                                                 "listen", *map(str, ports)],
                                     "securityContext": {"runAsUser": 0, "allowPrivilegeEscalation": False,
                                                         "capabilities": {"drop": ["ALL"],
                                                                          "add": ["NET_BIND_SERVICE"]}}}]}}


def main():
    registry, witness, out = sys.argv[1:]
    whost, wport = witness.rsplit(":", 1)
    code = (c.HERE / "probe.py").read_text()
    a, b = c.nodes()
    nodes = [a, b]
    c.namespace(c.LAB)
    c.namespace(c.SYS)
    c.namespace("trg-control")
    c.apply(policies.render())
    c.apply([pod(registry, r, ns, nodes[n], ports, code) for r, (ns, n, ports) in ROLES.items()])
    for r, (ns, _, _) in ROLES.items():
        c.k("wait", "-n", ns, "pod/iso-" + r, "--for=condition=Ready", "--timeout=180s", timeout=200)
    ips = {r: c.get("pod", "iso-" + r, "-n", ns)["status"]["podIP"] for r, (ns, _, _) in ROLES.items()}
    api = c.get("svc", "kubernetes", "-n", "default")["spec"]["clusterIP"]
    node_b = [x["address"] for x in c.get("node", b)["status"]["addresses"] if x["type"] == "InternalIP"][0]
    targets = [("%s:%d" % (r, p), ips[r], p) for r, (_, _, ports) in ROLES.items() for p in ports]
    targets += [("api:443", api, 443), ("imds:80", "169.254.169.254", 80),
                ("wireserver:80", "168.63.129.16", 80), ("witness", whost, int(wport)),
                ("node-b:10250", node_b, 10250)]
    import time
    time.sleep(20)  # propagation des identités et des politiques avant mesure
    rows, failures = [], []
    for role, (ns, _, ports) in ROLES.items():
        mine = [t for t in targets if not t[0].startswith(role + ":")]
        if role == "open-control":
            mine = [t for t in targets if t[0] != "open-control:9000"]
        cfg = json.dumps({"role": role, "cycles": 3, "targets": mine})
        text = c.k("exec", "-n", ns, "iso-" + role, "--", "/usr/bin/python3", "-I", "-B", "-S", "-c",
                   code, "matrix", cfg, timeout=600)
        for line in text.splitlines():
            row = json.loads(line)
            ok = row["result"] == "connected"
            if role == "open-control":
                expected = row["target"] in CONTROL_OPEN
                if row["target"] not in CONTROL_OPEN and row["target"].split(":")[0] not in ("blue", "green", "proxy", "backend"):
                    continue
            else:
                expected = row["target"] in ALLOWED[role]
            row["expected"] = "connected" if expected else "blocked"
            row["pass"] = ok == expected
            rows.append(row)
            if not row["pass"]:
                failures.append(row)
    result = {"checks": len(rows), "failures": len(failures), "verdict": "PASS" if not failures else "FAIL",
              "rows": rows}
    with open(out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps({"checks": len(rows), "failures": len(failures), "first_failures": failures[:12]}, indent=1))
    c.drop_namespaces(c.LAB, c.SYS, "trg-control")


if __name__ == "__main__":
    main()
