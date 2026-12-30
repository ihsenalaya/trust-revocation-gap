"""Review only. Build scoped AKS peer candidates, never a kubectl List."""
import argparse
import ipaddress
import json
from pathlib import Path
import sys
import re
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parent))
import prepare as p
from audit_probe import objpairs
PRIVATE=[ipaddress.IPv4Network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")]


def private(x):
    addr=ipaddress.IPv4Address(x)
    p.need(isinstance(x,str) and str(addr)==x and any(addr in net for net in PRIVATE),"private IPv4 host required")
    return str(addr)


def exact(ips):
    p.need(isinstance(ips,list) and 1<=len(ips)<=4 and len(set(ips))==len(ips),"explicit addresses")
    return [dict(ipBlock=dict(cidr=private(host)+"/32")) for host in ips]


def service_hosts(run,svc):
    out=[]
    p.need(len(svc)==2,"service count")
    for color in ("blue","green"):
        v,=[r for r in svc if r["metadata"]["name"]==color]
        m,s=v["metadata"],v["spec"]
        p.need(v["kind"]=="Service" and m["namespace"]==p.LAB and m["labels"][p.RUN]==run and m["uid"] and
            m["resourceVersion"] and not m.get("deletionTimestamp") and
            s["type"]=="ClusterIP" and not s.get("externalIPs") and not s.get("externalName") and
            s["selector"]=={p.RUN:run,p.ROLE:color} and s["ipFamilies"]==["IPv4"] and
            s["clusterIPs"]==[s["clusterIP"]],"service scope")
        port,=s["ports"]
        p.need(port["port"]==port["targetPort"]==443 and port["protocol"]=="TCP","service port")
        out.append(dict(ip=private(s["clusterIP"]),hostnames=[color+"."+p.LAB+".svc"]))
    p.need(out[0]["ip"]!=out[1]["ip"] and svc[0]["metadata"]["uid"]!=svc[1]["metadata"]["uid"],"service identity")
    return out


def review(run,d):
    p.need(re.fullmatch("[a-z][a-z0-9-]{1,28}[a-z0-9]",run) and
           set(d)=={"api_destinations","webhook_sources","services"},"scope")
    a=SimpleNamespace(run=run)
    aliases=service_hosts(run,d["services"])
    api=exact(d["api_destinations"])
    sources=exact(d["webhook_sources"])
    p.need(not {r["ip"] for r in aliases}.intersection(d["api_destinations"]+d["webhook_sources"]),"overlap")
    api_out=[p.traffic("to",api,[443])]
    allow_api=[p.traffic("from",sources,[8443])]
    candidates=[]
    # Only the isolated validation listener and pinned application peers.
    for side in ("blue","green"):
        candidates.append(p.policy(a,p.LAB,"bg-path-"+side,p.match(a,side),
          ingress=allow_api+[p.traffic("from",[p.peer(a,"proxy")],[443])],
          egress=api_out))
    candidates.append(p.policy(a,p.LAB,"bg-path-proxy",p.match(a,"proxy"),
        ingress=[p.traffic("from",[p.peer(a,"load",p.SYS)],[8443])],
        egress=[p.traffic("to",[p.peer(a,"blue"),p.peer(a,"green")],[443])]))
    candidates.append(p.policy(a,p.SYS,"bg-path-load",p.match(a,"load"),
        egress=[p.traffic("to",[p.peer(a,"proxy")],[8443])]))
    for name in ("controller","guard","agent"):
        candidates.append(p.policy(a,p.SYS,"bg-path-"+name,p.match(a,name),
            ingress=allow_api if name=="guard" else [],egress=api_out))
    # No DNS egress. Request IP bindings for the proxy Deployment only after
    # readback of the blue/green ClusterIPs, before any application activation.
    return dict(policies_for_review=candidates,proxy_host_aliases=aliases,
        service_binding_sha256=p.hash_value(d["services"]),
        deployment_authorized=False,
        not_checked=["identity_of_private_API_and_control_plane_sources","host_network_bypass",
          "managed_Cilium_service_translation","webhook_dry_run","all_other_active_policies",
          "retest_after_policy_change","lab_signatures","endpoint_and_runtime_identity"])


if __name__=="__main__":
    arg=argparse.ArgumentParser()
    arg.add_argument("--run",required=True)
    a=arg.parse_args()
    print(json.dumps(review(a.run,json.loads(sys.stdin.buffer.read(),object_pairs_hook=objpairs)),sort_keys=True))
