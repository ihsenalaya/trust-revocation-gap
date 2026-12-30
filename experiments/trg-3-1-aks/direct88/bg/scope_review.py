"""Offline scope audit. Distinguish Kubernetes intent, Cilium status and packet proof."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parent))
import prepare as p
from audit_probe import objpairs
RUN="bg31-261230-01"
ROLES=("blue","green","sink")


def assert_scope(rows):
    def norm(spec):
        return {k:v for k,v in spec.items() if not (k in ("ingress","egress") and not v)}
    expected={o["metadata"]["name"]:norm(o["spec"]) for o in p.fence(SimpleNamespace(run=RUN))
              if o["kind"]=="NetworkPolicy" and o["metadata"]["namespace"]==p.LAB}
    seen=set()
    for doc in rows:
        meta=doc["metadata"]
        p.need(meta["namespace"]==p.LAB and doc["apiVersion"]==p.NET and doc["kind"]=="NetworkPolicy"
               and meta["labels"][p.RUN]==RUN and meta["uid"] and meta["resourceVersion"] and
               not meta.get("deletionTimestamp") and meta["uid"] not in seen,"identity")
        seen.add(meta["uid"])
        p.need(expected.pop(meta["name"])==norm(doc["spec"]),"policy drift")
    p.need(not expected,"coverage")


def positive(x):
    return type(x) is int and x>0


def link(role,obj):
    pod,cep=obj["pod"],obj["cep"]
    for row,k in ((pod,"Pod"),(cep,"CiliumEndpoint")):
        m=row["metadata"]
        p.need(row["kind"]==k and m["name"]=="bg-"+role and m["namespace"]==p.LAB and
               m["resourceVersion"] and m["uid"] and not m.get("deletionTimestamp"),"owner")
    labels=pod["metadata"]["labels"]
    target="backend" if role=="sink" else role
    owner,=cep["metadata"]["ownerReferences"]
    p.need(pod["apiVersion"]=="v1" and cep["apiVersion"]=="cilium.io/v2" and
      owner["kind"]=="Pod" and owner["apiVersion"]=="v1" and owner["uid"]==pod["metadata"]["uid"] and
      owner["name"]==pod["metadata"]["name"] and labels[p.RUN]==RUN and labels[p.MARK]==role and labels[p.ROLE]==target,"link")
    spec=pod["spec"]
    image,=spec["images"]
    p.need(spec["nodeName"] and not spec["hostNetwork"] and spec["automountServiceAccountToken"] is False
           and spec["serviceAccountName"]==p.SA and image.endswith(p.PIN) and
           re.fullmatch("trg31[a-z0-9]+[.]azurecr[.]io",image[:-len(p.PIN)]),"image")
    ps,cs=pod["status"],cep["status"]
    address,=cs["networking"]["addressing"]
    p.need(ps["phase"]=="Running" and ps["podIPs"]==[{"ip":ps["podIP"]}] and
           not address.get("ipv6") and address["ipv4"]==ps["podIP"] and
           cs["networking"]["node"]==ps["hostIP"] and ipaddress.IPv4Address(ps["podIP"]).is_private and
           ipaddress.IPv4Address(ps["hostIP"]).is_private and cs["state"]=="ready" and
           positive(cs["identity"]["id"]) and positive(cs["id"]),"endpoint")
    return (pod["metadata"]["uid"],cep["metadata"]["uid"],ps["podIP"],(ps["hostIP"],cs["id"]),cs["identity"]["id"])


def check_status(obj,backend):
    state=obj["cep"]["status"]["policy"]
    for side in ("ingress","egress"):
        r=state[side]
        p.need(r["enforcing"] is True and r.get("state","enforcing")=="enforcing" and
               not r.get("adding") and not r.get("removing"),"not enforcing")
    allowed=state["egress"]["allowed"]
    tuples=[(r["identity"],r["dest-port"],r["protocol"]) for r in allowed]
    p.need(tuples==[(backend,8080,6)],"unexpected destination")
    return "EXTRA_INGRESS" if state["ingress"].get("allowed") else "ONLY_BACKEND_CEP"


def reduce_scope(d,archived=False):
    hazards=[]
    if archived:
        p.need("lab" not in d and all(r["metadata"]["namespace"] in (p.LAB,p.SYS)
              for r in d["policies"]),"archive source")
        rows=[r for r in d["policies"] if r["metadata"]["namespace"]==p.LAB]
        cnp=ccnp="UNKNOWN"
        subjects={}
    else:
        p.need(d["run"]==RUN,"run")
        rows=d.get("lab")
        cnp=d.get("cnp") or "UNKNOWN"
        ccnp=d.get("ccnp") or "UNKNOWN"
        subjects=d.get("subjects",{})
    p.need(cnp in ("EMPTY","PRESENT","UNKNOWN") and ccnp in ("EMPTY","PRESENT","UNKNOWN"),"coverage")
    try:
        assert_scope(rows)
        np="MATCH"
    except (ValueError,TypeError,KeyError,AttributeError):
        np="UNVERIFIED"
        hazards.append("network_policy_scope")
    if cnp!="EMPTY":
        hazards.append("namespace_cnp_"+cnp.lower())
    if ccnp!="EMPTY":
        hazards.append("cluster_ccnp_"+ccnp.lower())
    cep={k:"NOT_OBSERVED" for k in ("blue","green")}
    try:
        links={role:link(role,subjects[role]) for role in ROLES}
        p.need(all(len(set(group))==len(ROLES) for group in zip(*links.values())),"ambiguous endpoint")
        p.need(links["blue"][3][0]==links["sink"][3][0]!=links["green"][3][0],"placement")
        for role in cep:
            try:
                cep[role]=check_status(subjects[role],links["sink"][4])
            except (KeyError,TypeError,ValueError,AttributeError):
                cep[role]="POLICY_UNVERIFIED"
    except (ValueError,TypeError,KeyError,AttributeError):
        hazards.append("missing_or_ambiguous_live_binding")
    if any(v!="ONLY_BACKEND_CEP" for v in cep.values()):
        hazards.append("effective_policy_incomplete_or_additional")
    # No packets are sent. Never infer host reachability or packet filtering from API state.
    return dict(input_sha256=p.hash_value(d),kind="archived_intent" if archived else "live_snapshot",
           lab_policies=len(rows) if isinstance(rows,list) else None,
           lab_match=np,explicit_k8s_egress="backend TCP/8080 only" if np=="MATCH" else None,
           cnp=cnp,ccnp=ccnp,endpoint_status=cep,
           private_api_visibility="NOT_EVALUATED",host_access="INCONCLUSIVE",public_access="INCONCLUSIVE",
           historical_approved=False,gaps=hazards+["host_exception","effective_egress_not_tested","point_in_time_only"])


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--archived",action="store_true")
    args=parser.parse_args()
    verdict=reduce_scope(json.loads(sys.stdin.buffer.read().decode("utf-8-sig"),object_pairs_hook=objpairs),args.archived)
    print(json.dumps(verdict,sort_keys=True))
    raise SystemExit(2)
