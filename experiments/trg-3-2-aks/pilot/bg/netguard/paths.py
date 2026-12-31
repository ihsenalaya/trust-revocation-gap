"""Controller policy scope and unprivileged TCP substitutes. Renders only, no API."""
import argparse
import collections
import json
from pathlib import Path
import sys
import hashlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import guard as g
from guard import p, audit

p.need(hashlib.sha256((g.base/"network_review.py").read_bytes().replace(b"\r\n",b"\n")).hexdigest()
       == "6652f4c0fb4128872e7c5c5c76be23aeda769dd81d87ec40c9e1f5dc3d65cf42", "network_review.py")
import network_review as nr

SIDES = ("blue","green")
ORDER = ("backend","blue","green","proxy","load")
STAGES = {"backend":ORDER[:1],"colors":SIDES,"proxy":("proxy",),"load":("load",)}
PORTS = {"backend":[8080,8081],"blue":[443,8443],"green":[443,8443],"proxy":[8443],"load":[]}
MARK = "trg31.io/path-substitute"
WIRE = (HERE/"wires.py").read_text(encoding="utf-8")


def services(a):
    for name in ("backend","proxy","blue","green","blue-validation","green-validation"):
        role = name.split("-")[0]
        port = 8080 if role=="backend" else 443
        target = 8443 if name.endswith("-validation") or name=="proxy" else port
        spec = dict(type="ClusterIP",ipFamilyPolicy="SingleStack",ipFamilies=["IPv4"],
                    selector=p.match(a,role),ports=[dict(name="https" if port==443 else "http",
                        port=port,targetPort=target,protocol="TCP")])
        yield p.item(a,"Service",p.LAB,name,spec=spec)


def addresses(a,d):
    ips,ids = {}, set()
    p.need(len(d["services"])==6,"six Services required")
    for want in services(a):
        name = want["metadata"]["name"]
        q, = [v for v in d["services"] if v["metadata"]["name"]==name]
        m,s = q["metadata"],q["spec"]
        p.need(q["kind"]=="Service" and m["namespace"]==p.LAB and m["labels"][p.RUN]==a.run
               and m["uid"] and m["resourceVersion"] and not m.get("deletionTimestamp")
               and all(s[k]==v for k,v in want["spec"].items()) and not s.get("externalIPs")
               and not s.get("externalName") and not (q.get("status",{}).get("loadBalancer") or {}).get("ingress")
               and s["clusterIPs"]==[s["clusterIP"]],"service drift")
        ips[name] = nr.private(s["clusterIP"])
        ids.add(m["uid"])
    p.need(len(set(ips.values()))==len(ids)==6 and
           not set(ips.values()).intersection(d["api_destinations"]+d["webhook_sources"]), "address overlap")
    return ips


def extra(a,d):
    addresses(a,d)
    params = {k:d[k] for k in ("api_destinations","webhook_sources")}
    params["services"] = [s for s in d["services"] if s["metadata"]["name"] in SIDES]
    yield from nr.review(a.run,params)["policies_for_review"]
    # Import lazily because aliases reuses this module's service checks.
    sys.path.insert(0,str(HERE.parent/"adapter"))
    import aliases
    p.need(Path(aliases.__file__).resolve()==HERE.parent/"adapter"/"aliases.py", "alias source")
    yield from aliases.project(a.run,d)["witness_candidates"]
    for side in SIDES:
        yield dict(apiVersion="cilium.io/v2",kind="CiliumNetworkPolicy",
            metadata={"name":"bg-controller-deny-"+side,"namespace":p.LAB,"labels":{p.RUN:a.run}},
            spec=dict(endpointSelector={"matchLabels":p.match(a,side)},
                      egressDeny=[{"toCIDR":[g.METADATA]},{"toEntities":["host","remote-node"]}],
                      ingressDeny=[{"fromEntities":["host","remote-node"]}]))


def check(a,d):
    required = list(extra(a,d))
    p.need(len(d["accounts"])==2,"accounts")
    for ns in (p.LAB,p.SYS):
        sa, = [v for v in d["accounts"] if v["metadata"]["namespace"]==ns]
        m = sa["metadata"]
        p.need(m["name"]==p.SA and m["uid"] and not m.get("deletionTimestamp") and
               m["labels"][p.RUN]==a.run and sa["automountServiceAccountToken"] is False
               and not sa.get("secrets") and not sa.get("imagePullSecrets") and
               not any("identity" in k for k in m.get("annotations",{})), "account")
    def existing(k):
        return [v for v in d[k] if not any((q["metadata"]["namespace"],q["metadata"]["name"]) ==
            (v["metadata"]["namespace"],v["metadata"]["name"]) for q in required)]
    parent = g.check(a,dict(d,policies=existing("policies"),cilium=existing("cilium")))
    def normal(s):
        return {k:v for k,v in s.items() if not (k in ("ingress","egress") and not v)}
    pins = []
    for q in required:
        rows = d["policies" if q["kind"]=="NetworkPolicy" else "cilium"]
        obj, = [row for row in rows if row["metadata"]["name"]==q["metadata"]["name"]]
        m = obj["metadata"]
        p.need(m["namespace"]==q["metadata"]["namespace"] and m["labels"][p.RUN]==a.run and
               m["uid"] and m["resourceVersion"] and not m.get("deletionTimestamp") and
               obj["kind"]==q["kind"] and obj["apiVersion"]==q["apiVersion"] and
               normal(obj["spec"])==normal(q["spec"]) and not obj.get("specs"),"unexpected policy")
        pins.append((m["uid"],m.get("generation"),q))
    ids = sorted((s["metadata"]["name"],s["metadata"]["uid"]) for s in d["services"])
    return p.hash_value([parent,pins,ids,addresses(a,d),sorted(q["metadata"]["uid"] for q in d["accounts"])])


def pod(a,d,role,known):
    ips = addresses(a,d)
    tests = []
    def test(name,via,allow,other_port=None):
        target = name.split("-")[0]
        port = other_port or (8080 if name=="backend" else 443)
        listener = 8443 if name.endswith("-validation") or name=="proxy" else port
        addr = ips[name] if via=="svc" else known[target]
        tests.append([name+"-"+via+"-"+str(listener),addr,port if via=="svc" else listener,
                      target,listener,allow])
    for via in ("pod","svc"):
        if role in SIDES:
            test("backend",via,True)
        elif role=="proxy":
            for side in SIDES:
                test(side,via,True)
                test(side+"-validation",via,False)
        elif role=="load":
            test("proxy",via,True)
            test("backend",via,True)
            for side in SIDES:
                test(side,via,False)
    if role in SIDES:
        test("backend","pod",False,8081)
    cfg = dict(run=a.run,role=role,listen=PORTS[role],tests=tests)
    out = p.pod(a,"sink")
    ns = p.SYS if role=="load" else p.LAB
    out["metadata"] = dict(name="path-"+role,namespace=ns,
                           labels={**p.match(a,role),MARK:"true","app":role,"app.kubernetes.io/part-of":p.LAB})
    s = out["spec"]
    s["nodeSelector"].update({"trg31.io/disposable":"true",
        "kubernetes.io/hostname":a.nodes[int(role in ("green","load"))]})
    c, = s["containers"]
    c["command"][-1]=WIRE
    c["env"]=[dict(name="SCOPE",value=json.dumps(cfg,separators=(",",":")))]
    if role in SIDES:
        c["securityContext"]["capabilities"]["add"]=["NET_BIND_SERVICE"]
    if PORTS[role]:
        c["readinessProbe"]["exec"]["command"][-1] = ("import socket; "
            + "; ".join("socket.create_connection(('127.0.0.1',%d),1).close()"%port for port in PORTS[role]))
    else:
        del c["readinessProbe"]
        s["activeDeadlineSeconds"]=60
    return out


def bind(a,d,roles):
    p.need(len(d["pods"])==len(roles), "unexpected Pod count")
    known,seen = {},set()
    for role in roles:
        expected = pod(a,d,role,known)
        m0,s0 = expected["metadata"],expected["spec"]
        q, = [v for v in d["pods"] if v["metadata"]["name"]==m0["name"]]
        m,s,t = q["metadata"],q["spec"],q["status"]
        c, = s["containers"]
        st, = t["containerStatuses"]
        p.need(m["namespace"]==m0["namespace"] and m["labels"]==m0["labels"] and m["uid"] and
               not m.get("ownerReferences") and not m.get("deletionTimestamp") and
               all(s[k]==v for k,v in s0.items() if k!="containers") and
               all(c[k]==v for k,v in s0["containers"][0].items() if k not in ("readinessProbe","resources")) and
               not any(s.get(k) for k in ("hostNetwork","hostIPC","hostPID","initContainers","volumes",
                   "ephemeralContainers","imagePullSecrets","hostAliases")) and
               not any(c.get(k) for k in ("envFrom","args","volumeMounts","lifecycle","ports")),"substitute drift")
        p.need(st["name"]=="probe" and st["imageID"] in (c["image"],"docker-pullable://"+c["image"],c["image"].split("@")[1]) and
               st["containerID"].startswith("containerd://") and st["restartCount"]==0 and
               s["nodeName"]==s0["nodeSelector"]["kubernetes.io/hostname"], "runtime")
        if role=="load":
            p.need(t["phase"]=="Succeeded" and st["state"]["terminated"]["exitCode"]==0,"load")
        else:
            p.need(t["phase"]=="Running" and st["ready"] and
                   c["readinessProbe"]["exec"]==s0["containers"][0]["readinessProbe"]["exec"],"listener")
        known[role] = nr.private(t["podIP"])
        seen.update((m["uid"],st["containerID"],known[role]))
    p.need(len(seen)==3*len(roles) and not set(known.values()).intersection(
        list(addresses(a,d).values())+d["api_destinations"]+d["webhook_sources"]), "ambiguous Pod")
    for svc in d["services"]:
        m = svc["metadata"]
        role = svc["spec"]["selector"][p.ROLE]
        found = []
        for sl in d["slices"]:
            meta = sl["metadata"]
            if meta["labels"].get("kubernetes.io/service-name") != m["name"]:
                continue
            owner, = meta["ownerReferences"]
            p.need(meta["namespace"]==p.LAB and not meta.get("deletionTimestamp") and
                   sl["addressType"]=="IPv4" and owner["kind"]=="Service" and
                   owner["uid"]==m["uid"] and owner["name"]==m["name"],"Service identity")
            for ep in sl.get("endpoints") or []:
                pt, = sl["ports"]
                podmeta, = [v["metadata"] for v in d["pods"] if v["metadata"]["name"]=="path-"+role]
                ref = ep["targetRef"]
                p.need(pt["protocol"]=="TCP" and pt["port"]==svc["spec"]["ports"][0]["targetPort"] and
                       ep["conditions"]["ready"] is True and not ep["conditions"].get("terminating")
                       and ref["kind"]=="Pod" and ref["namespace"]==p.LAB and ref["uid"]==podmeta["uid"]
                       and ref["name"]==podmeta["name"] and ep["addresses"]==[known[role]],"endpoint drift")
                found.append(ep)
        p.need(len(found)==int(role in known),"endpoint coverage")
    return known


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("stage",choices=["services","policies","verify",*STAGES])
    parser.add_argument("--run",required=True)
    parser.add_argument("--nodes",nargs=2,required=True)
    parser.add_argument("--registry",required=True)
    a = parser.parse_args()
    p.scope(a)
    if a.stage=="services":
        items = list(services(a))
    else:
        d = json.loads(sys.stdin.buffer.read(),object_pairs_hook=audit.objpairs)
        if a.stage=="policies":
            items=list(extra(a,d))
        elif a.stage=="verify":
            result = verify(a,d)
            print(json.dumps(result,sort_keys=True))
            return 0 if result["control"]=="PASS" else 2
        else:
            check(a,d)
            roles = STAGES[a.stage]
            known = bind(a,d,ORDER[:ORDER.index(roles[0])])
            items = [pod(a,d,r,known) for r in roles]
    print(json.dumps(dict(apiVersion="v1",kind="List",items=items),separators=(",",":")))
    return 0


def verify(a,d):
    observed = collections.Counter()
    expected = collections.Counter()
    counts = collections.Counter()
    errors, failures = [], []
    summary = {"control":"INCONCLUSIVE","historical_approved":False,"errors":errors,
               "failures":failures,"counts":counts}
    for role in ORDER:
        try:
            log = audit.rows(d["logs"][role])
            rows = []
            for v in log:
                p.need(v["role"]==role and v["run"]==a.run,"event identity")
                if v["event"]=="reply":
                    observed[(role,v["port"],v["ticket"])] += 1
                else:
                    rows.append(v)
            p.need(rows[0]["event"]=="begin","begin")
            spec = pod(a,d,role,dict.fromkeys(ORDER,"local"))["spec"]
            steps = json.loads(spec["containers"][0]["env"][0]["value"])["tests"]*3
            if len(rows)!=len(steps)+2 or rows[-1]["event"]!="end" or rows[-1].get("count")!=len(steps):
                errors.append(role+"-coverage")
            prev = rows[0]["start"]+15000000000
            for i,(v,step) in enumerate(zip(rows[1:],steps)):
                name,_,_,peer,port,allowed = step
                p.need(v["event"]=="sample" and v["seq"]==i and v["path"]==name and
                       prev<=v["start"]<=v["end"],"order")
                prev = v["end"]
                if not allowed and v["observed"] in ("connected","echo"):
                    failures.append([role,i,name])
                elif not allowed and v["observed"]=="timeout" and v["end"]-v["start"]>=700000000:
                    counts["timeout"] += 1
                elif allowed and v["observed"]=="echo":
                    expected[(peer,port,"BG32:"+a.run+":"+role+":"+str(i))] += 1
                    counts["echo"] += 1
                else:
                    errors.append([role,i,name])
        except (ValueError,TypeError,KeyError,IndexError):
            errors.append(role+"-coverage")
    if expected!=observed:
        errors.append("echo receipts")
    try:
        before = d["before"]
        pins = check(a,d)
        p.need(check(a,before)==pins and not before["pods"],"before/after")
        known = bind(a,d,ORDER)
        summary.update(fence_sha256=pins,identity_sha256=p.hash_value(sorted((q["metadata"]["uid"],
                       q["status"]["containerStatuses"][0]["containerID"], q["status"]["podIP"]) for q in d["pods"])),
                       logs_sha256=p.hash_value(d["logs"]))
    except (ValueError,TypeError,KeyError,IndexError):
        errors.append("policy or identity")
    summary["control"] = "FAIL" if failures else "INCONCLUSIVE" if errors else "PASS"
    return summary


if __name__=="__main__":
    raise SystemExit(main())
