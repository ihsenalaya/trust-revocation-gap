"""Read-only BG isolation decision. Never a launcher or historical image admission."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
CURRENT=HERE.parents[1]/"audit/current/network.json"
PROTOCOL=HERE.parents[2]/"trg-3-1-ingressnightmare-blue-green/PROTOCOL.md"
PINS={
    "scope":"7648a64926c83b7f4c8a45c5ac71a1d9f2d9a16759f8d3a4a51c492a99103ccb",
    "protocol":"a04a901c7598f88a0ec29f115291da631f81242c251f0336e286ced26065c768",
    "staged":"286e2c49edb333e367d9706b639b799b08ab7bdc20c79cf48b632cac61b5be7e",
    "network":"d86b28334870caca7a86267ec35c4cd0140cd67dee14e65a553a89bda0a39e45",
    "admission":"f594b436047cc2b35e7a034da815f8df2103f6418d10fece045c9bd0ac0abbe6"
}

def need(ok):
    if not ok:raise ValueError("unverified input")

def unique(pairs):
    out=dict(pairs)
    need(len(out)==len(pairs))
    return out

def read(raw):
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:need(False))

def sha(raw):return hashlib.sha256(raw).hexdigest()

def background(root):
    directory=root/"direct88"
    files={
        "protocol":PROTOCOL,
        "staged":directory/"bg/staged.py",
        "network":directory/"bg/bg31-261230-01-warm-anon.json",
        "admission":directory/"kyverno/admissions-20261230.json"
    }
    blobs={k:path.read_bytes() for k,path in files.items()}
    for k,data in blobs.items():need(sha(data)==PINS[k])
    need("Aucun déploiement sans cible jetable autorisée isolée" in blobs["protocol"].decode())
    need(b'"trg31.io/disposable":"true"' in blobs["staged"])
    warm=read(blobs["network"])
    need(warm["control"]=="PASS" and warm["historical_approved"] is False and warm["errors"]==warm["failures"]==[])
    ky=read(blobs["admission"])
    rows=ky["results"]
    expected=[("neg","blue","signature",1),("neg","green","signature",1),
              ("positive","blue","server-accepted",0),("positive","green","server-accepted",0),
              ("revoke","blue","revoked",1),("revoke","green","server-accepted",0)]
    need(ky["deployment"][0]["pods"]==0 and [(v["phase"],v["role"],v["cause"],v["kubectl_rc"]) for v in rows]==expected)
    need(all(v["verified"]=="PASS" and re.fullmatch("[a-f0-9]{64}",v["response_sha256"]) for v in rows))
    return dict(pinned_inputs={k:PINS[k] for k in blobs},historical_probe_counts=warm["counts"],
                metadata_probes_in_prior_archive_only=True,kyverno_dry_runs=len(rows),kyverno_pods_running=0)

def snapshot(raw):
    x=read(raw)
    need(x["schema"]=="trg.bg.nodes/1" and x["scope_checked"] is True and x["unchanged"] is True
         and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ",x["utc"]) and len(x["workers"])==2)
    selected=0
    for node in x["workers"]:
        need(all(type(node[k]) is bool for k in ("linux","amd64","ready","selector")))
        selected+=all(node[k] for k in ("linux","amd64","ready","selector"))
    return dict(snapshot_sha256=sha(raw),utc=x["utc"],ready_matching_workers=selected,
                demonstrates_disposability=False,linked_to_prior_nodes=False)

def assess(data,worker_view=None):
    need(data["pilot_started"] is False and data["disposition"]=="NOT_RUN")
    need(type(data["nodes"]) is int and data["nodes"]==2 and type(data["policyCount"]) is int and
         data["policyCount"]>=0 and type(data["endpointObservations"]) is int and data["endpointObservations"]>=0)
    need(data["cnp"] in ("UNKNOWN","EMPTY","PRESENT") and data["ccnp"] in ("UNKNOWN","EMPTY","PRESENT"))
    for name in ("defaultDeny","privateAPI","nodePublic","imds","disposable"):
        need(data[name] is None or type(data[name]) is bool)
    need(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d)?Z",data["snapshot_utc"]))
    gaps=["authorized_disposable_clean_target_not_attested",
          "signed_current_inventory_missing","host_exception_unresolved","all_public_egress_not_established",
          "cloud_identity_exclusion_not_established","api_webhook_exception_not_verified",
          "effective_controller_and_endpoint_binding_missing","agent_host_prerequisites_out_of_scope"]
    if data["disposable"] is not True:gaps.append("no_positive_disposable_designation")
    if data["imds"] is not True:gaps.append("no_positive_metadata_service_restriction")
    if data["endpointObservations"]==0:gaps.append("no_live_endpoint")
    if data["nodePublic"] is not False or data["privateAPI"] is not True:gaps.append("private_surface_not_confirmed")
    if data["defaultDeny"] is not True or data["policyCount"]!=6:gaps.append("policy_census_unexpected")
    if data["cnp"]!="EMPTY" or data["ccnp"]!="EMPTY":gaps.append("additional_or_unknown_cilium_rules")
    if data["kernelCNI"]!="cilium":gaps.append("dataplane_unverified")
    if worker_view is None:gaps.append("node_selector_not_observed")
    elif worker_view["ready_matching_workers"]<2:gaps.append("two_matching_workers_not_demonstrated")
    # Positive labels, private API or a previous denial cannot constitute admission.
    return dict(schema="trg.bg.isolation-review/1",scope="read_only",isolation="INCONCLUSIVE",
                historical_approved=False,pilots_executed_by_review=0,pilot_disposition="NOT_RUN",
                source_snapshot_utc=data["snapshot_utc"],node_count=data["nodes"],
                cilium_namespaced=data["cnp"],cilium_clusterwide=data["ccnp"],
                endpoint_observations=data["endpointObservations"],k8s_default_deny=data["defaultDeny"],
                host_access="INCONCLUSIVE",public_access="INCONCLUSIVE",worker_view=worker_view,
                metadata_restriction="NOT_ATTESTED" if data["imds"] is not True else "REPORTED_ONLY",gaps=gaps)

def review(root,view=None):
    network=CURRENT.read_bytes()
    need(sha(network)==PINS["scope"])
    out=assess(read(network),snapshot(view.read_bytes()) if view is not None else None)
    if root is not None:out["historical_context"]=background(root)
    out["network_sha256"]=PINS["scope"]
    return out

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path)
    p.add_argument("--workers",type=Path)
    opt=p.parse_args()
    try:out=review(opt.aks_root,opt.workers)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,IndexError):
        print(json.dumps(dict(isolation="INCONCLUSIVE",historical_approved=False,error="UNVERIFIED_INPUT")))
        sys.exit(3)
    print(json.dumps(out,sort_keys=True,indent=2))
    sys.exit(2)
