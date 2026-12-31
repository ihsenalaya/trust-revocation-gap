"""Read only the existing probe namespaces, their policies, and benign Pod logs."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guard as g
from guard import p, audit

NP = "networkpolicies.networking.k8s.io"
CNP = "ciliumnetworkpolicies.cilium.io"
CCNP = "ciliumclusterwidenetworkpolicies.cilium.io"
NS = (p.LAB, p.SYS)


def read(a, stage):
    def call(*args, json_output=True):
        raw = subprocess.check_output(["kubectl", "--context="+a.context, "--request-timeout=12s", *args])
        if json_output:
            return json.loads(raw, object_pairs_hook=audit.objpairs)
        return raw.decode("utf-8")

    def get(ns, *args):
        return call("-n", ns, "get", *args, "-o", "json")

    if stage == "rights":
        needed = [("list", CCNP)]
        for ns in NS:
            for verb, resources in [
                ("create", (NP,CNP,"pods","serviceaccounts")),
                ("list", (NP,CNP,"pods","services")),
                ("get", ("serviceaccounts","pods")),
                ("delete", ("pods",))]:
                needed.extend(("-n", ns, verb, kind) for kind in resources)
            needed.append(("-n", ns, "get", "pods", "--subresource=log"))
        missing = []
        for args in needed:
            try:
                allowed = call("auth","can-i",*args,json_output=False).strip() == "yes"
            except subprocess.CalledProcessError:
                allowed = False
            if not allowed:
                missing.append(args)
        return {"missing_or_unconfirmed": missing, "historical_approved": False}

    if stage == "servers":
        return [get(p.LAB,"pod","bg-sink"),get(p.SYS,"pod","bg-cross")]

    if stage in ("paths","paths-after"):
        import paths
        env = json.loads(sys.stdin.buffer.read(),object_pairs_hook=audit.objpairs)
        if stage=="paths":
            p.need(set(env)=={"api_destinations","webhook_sources"},"private IP lists only")
        d = {k:env[k] for k in ("api_destinations","webhook_sources")}
        d["services"] = get(p.LAB,"services")["items"]
        p.need(not get(p.SYS,"services")["items"],"unexpected system Service")
        d["slices"] = get(p.LAB,"endpointslices.discovery.k8s.io")["items"]
        d["clusterwide"] = call("get",CCNP,"-o","json")["items"]
        for key, resource in (("policies",NP),("cilium",CNP),("pods","pods")):
            d[key]=[v for ns in NS for v in get(ns,resource)["items"]]
        d["accounts"] = [get(ns,"serviceaccount",p.SA) for ns in NS]
        if stage=="paths-after":
            d.update(logs={},before=env)
            for role in paths.ORDER:
                ns = p.SYS if role=="load" else p.LAB
                name = "path-"+role
                row, = [v for v in d["pods"] if v["metadata"]["namespace"]==ns and v["metadata"]["name"]==name]
                m = row["metadata"]
                ctr, = row["spec"]["containers"]
                p.need(m["labels"][p.RUN]==a.run and m["labels"][paths.MARK]=="true" and
                       ctr["name"]=="probe" and ctr["image"]==a.registry+p.PIN and
                       ctr["command"][-1]==paths.WIRE,"scope")
                d["logs"][role] = call("-n",ns,"logs",name,"-c","probe",json_output=False)
                p.need(get(ns,"pod",name)["metadata"]["uid"]==m["uid"],"Pod replaced while reading")
        return d

    d = {"clusterwide":call("get",CCNP,"-o","json")["items"],"policies":[],"cilium":[]}
    pods, accounts = [], []
    for ns in NS:
        for key, resource in (("policies",NP),("cilium",CNP)):
            d[key].extend(get(ns,resource)["items"])
        p.need(get(ns,"services")["items"] == [], "unexpected service")
        pods.extend(get(ns,"pods")["items"])
        accounts.append(get(ns,"serviceaccount",p.SA))
    if stage == "before":
        p.need(not pods, "namespace already occupied")
        for sa in accounts:
            p.need(sa["metadata"]["labels"][p.RUN] == a.run and sa["automountServiceAccountToken"] is False
                   and not sa.get("secrets") and not sa.get("imagePullSecrets")
                   and not any("identity" in k for k in sa["metadata"].get("annotations",{})), "account")
        g.check(a,d)
        d["accounts"] = accounts
        return d

    d.update(pods=pods,accounts=accounts,
             before=json.loads(sys.stdin.buffer.read(),object_pairs_hook=audit.objpairs))
    # Never fetch logs for an arbitrary workload or a different image.
    for role in audit.ROLES:
        ns = p.SYS if role == "cross" else p.LAB
        name = "bg-"+role
        pod, = [v for v in pods if v["metadata"]["name"] == name and v["metadata"]["namespace"] == ns]
        m = pod["metadata"]
        ctr, = pod["spec"]["containers"]
        p.need(m["labels"][p.RUN] == a.run and m["labels"][p.MARK] == role
               and ctr["image"] == a.registry+p.PIN and ctr["name"] == "probe"
               and ctr["command"][-1] == (g.warm.WARM if role in g.warm.CLIENTS else g.warm.WIRE), "scope")
        d[role] = call("-n", ns, "logs", name, "-c", "probe", json_output=False)
        p.need(get(ns,"pod",name)["metadata"]["uid"] == m["uid"], "Pod replaced while reading")
    return d


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=("rights","before","servers","after","paths","paths-after"))
    parser.add_argument("--context", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--nodes", nargs=2, required=True)
    parser.add_argument("--registry", required=True)
    args = parser.parse_args()
    p.need(args.context.strip(), "explicit context required")
    p.scope(args)
    output = read(args, args.stage)
    print(json.dumps(output, separators=(",",":")))
    raise SystemExit(2 if args.stage=="rights" and output["missing_or_unconfirmed"] else 0)
