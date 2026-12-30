"""Read-only precondition review on a private snapshot. No Kubernetes client."""
from pathlib import Path
import ipaddress
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from plan import decode, require, S

SERVICE="neuvector-svc-controller-api"
NS="neuvector"
ENFORCER="neuvector-enforcer-pod"
CONTROL="neuvector-controller-pod"
DIGEST=re.compile(r"sha256:[0-9a-f]{64}")


def meta(obj,kind,api,name=None):
    m=obj["metadata"]
    require(obj["kind"]==kind and obj["apiVersion"]==api and m["namespace"]==NS and
            m["uid"] and m["resourceVersion"] and not m.get("deletionTimestamp") and
            (name is None or m["name"]==name),"metadata")
    return m


def pod(p,app,image):
    m=meta(p,"Pod","v1")
    require(m["labels"]["app"]==app and p["status"]["phase"]=="Running","pod")
    cs,=[q for q in p["status"]["containerStatuses"] if q["name"]==app]
    require(cs["ready"] is True and "running" in cs["state"] and
            cs["imageID"].split("@")[-1]==image and
            re.fullmatch(r"containerd://[a-f0-9]{64}",cs["containerID"]),"image")
    return m,cs["containerID"]


def check(s,nodes,cluster,images,when):
    require(s["cluster_uid"]==cluster and len(nodes)==len(set(nodes))==2 and
            abs(when-s["utc_ns"])<=60*S and all(DIGEST.fullmatch(images[x])
            for x in ("controller","enforcer")),"snapshot")
    daemon=s["daemonset"]
    dm=meta(daemon,"DaemonSet","apps/v1",ENFORCER)
    state=daemon["status"]
    require(state["observedGeneration"]==dm["generation"] and
            state["numberReady"]==state["updatedNumberScheduled"]==state["desiredNumberScheduled"]==2
            and not state.get("numberUnavailable") and not state["numberMisscheduled"],"daemonset")
    observed={}
    for p in s["enforcers"]:
        m,container=pod(p,ENFORCER,images["enforcer"])
        ref,=m["ownerReferences"]
        node=p["spec"]["nodeName"]
        require(node in nodes and node not in observed and ref["uid"]==dm["uid"] and
                ref["kind"]=="DaemonSet" and ref["name"]==ENFORCER and ref["controller"] is True,
                "enforcer")
        observed[node]=(m["uid"],container)
    require(set(observed)==set(nodes) and len({c[1] for c in observed.values()})==2 and
            len({c[0] for c in observed.values()})==2,"coverage")
    service=s["service"]
    sm=meta(service,"Service","v1",SERVICE)
    spec=service["spec"]
    require(spec["type"]=="ClusterIP" and not spec.get("externalIPs") and
            ipaddress.ip_address(spec["clusterIP"]).is_private and spec["selector"]=={"app":CONTROL}
            and len(spec["ports"])==1 and spec["ports"][0]["port"]==10443 and
            spec["ports"][0]["protocol"]=="TCP" and spec["ports"][0].get("targetPort",10443)==10443,
            "service")
    controllers={}
    for p in s["controllers"]:
        m,container=pod(p,CONTROL,images["controller"])
        require(m["uid"] not in controllers and p["spec"]["nodeName"] in nodes,"controller")
        controllers[m["uid"]]=(p["status"]["podIP"],container)
    found=set()
    for sl in s["slices"]:
        meta(sl,"EndpointSlice","discovery.k8s.io/v1")
        ref,=sl["metadata"]["ownerReferences"]
        require(sl["metadata"]["labels"]["kubernetes.io/service-name"]==SERVICE and
                ref["uid"]==sm["uid"] and ref["kind"]=="Service" and sl["addressType"]=="IPv4" and
                any(q["port"]==10443 and q["protocol"]=="TCP" for q in sl["ports"]),"slice")
        for ep in sl["endpoints"]:
            target=ep["targetRef"]
            uid=target["uid"]
            require(target["kind"]=="Pod" and target["namespace"]==NS and uid not in found and
                    ep["conditions"]["ready"] is True and not ep["conditions"].get("terminating")
                    and ep["addresses"]==[controllers[uid][0]],"endpoint")
            found.add(uid)
    require(found and found==set(controllers),"api_coverage")
    return dm["uid"],sm["uid"],observed,controllers


if __name__=="__main__":
    try:
        if len(sys.argv)!=2:raise ValueError("arguments")
        snap=decode(Path(sys.argv[1]).read_bytes())
        import time
        check(snap["snapshot"],snap["nodes"],snap["cluster_uid"],snap["images"],time.time_ns())
        print("snapshot_consistent; runtime_and_authorization_not_verified")
    except Exception:
        print("missing_or_unverified; no acquisition",file=sys.stderr)
        raise SystemExit(3)
