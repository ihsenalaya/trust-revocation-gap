"""Relecture descriptive du pilote historique 01. Aucune attribution nouvelle, aucun accès réseau."""
from pathlib import Path
from collections import Counter
import csv
import datetime
import hashlib
import json
import re
import sys


PINS = {
    "p2.json": "6ef43e32ce8ff4c29134830c6bbe0d7d21aec4f55e6ec0099d354460282d7600",
    "cilium.jsonl": "487db1c677562aef94f38fa459b30eb74e5c0760ff6482db22527ac499faa8c0",
}
PUBLIC = "8292cd8390cdeb52522e72a52d3c0b0ed494135900c683f9a608d5bec27634df"
LABEL = "trustgap.io/quarantined"
NANO = 10**9


def need(ok):
    if not ok:
        raise ValueError("Écart avec les preuves historiques ou incohérence de structure")


def raw(path, pin):
    need(path.is_file() and not path.is_symlink())
    data = path.read_bytes()
    need(hashlib.sha256(data).hexdigest() == pin)
    return data


def unique(xs):
    item, = xs
    return item


def ns(text):
    sec, ns_part = text.rstrip("Z").split(".")
    need(text.endswith("Z") and re.fullmatch(r"[0-9]{1,9}", ns_part))
    t = datetime.datetime.fromisoformat(sec + "+00:00")
    return int(t.timestamp()) * NANO + int(ns_part.ljust(9, "0"))


def pod(m, stage, role):
    return unique([obj for obj in m[stage]["pods"]["items"]
                   if obj["metadata"]["labels"]["trg.io/role"] == role])


def project(folder):
    m = json.loads(raw(folder/"p2.json", PINS["p2.json"]))
    samples = [json.loads(x) for x in raw(folder/"cilium.jsonl", PINS["cilium.jsonl"]).splitlines()]
    meta = m["meta"]
    need(meta["pilot"] and meta["trial"]["trial"] == 1 and meta["trial"]["arm"] == "quarantine")
    need(m["agent_final"] == meta["cilium"])
    local = meta["cilium"]["local"]
    namespace = meta["namespace"]
    t0, high = m["t0"]
    pol = unique(m["after"]["policies"]["items"])
    spec = pol["spec"]
    owner = pol["metadata"]
    need(owner["namespace"] == namespace and m["deletion"]["uid"] == owner["uid"])
    need(spec == {"podSelector":{"matchLabels":{LABEL:"true"}},"policyTypes":["Ingress","Egress"]})
    for stage in ("empty","before","after","final"):
        need(not m[stage]["cnp"]["items"] and not m[stage]["ccnp"]["items"])
        need(len(m[stage]["policies"]["items"]) == int(stage == "after"))
    ids = {}
    prefixes = {}
    def alias(prefix, value):
        need(value not in ("",None))
        lookup = prefixes.setdefault(prefix,{})
        return lookup.setdefault(value, f"{prefix}{len(lookup)+1}")
    for role in ("target","client","witness"):
        for stage in ("before","after","final"):
            o = pod(m,stage,role)
            v = (o["metadata"]["name"],o["metadata"]["uid"],o["status"]["podIP"],
                 o["spec"]["nodeName"],o["status"]["hostIP"])
            need(ids.setdefault(role,v) == v and o["metadata"]["namespace"] == namespace)
            need((o["metadata"]["labels"].get(LABEL) == "true") == (role == "target" and stage != "before"))
    name,uid,ip,node,host = ids["target"]
    need(node == local["node"] != ids["client"][3] and node == ids["witness"][3])
    need(all(len({v[i] for v in ids.values()})==3 for i in [0,1,2]))
    expected = {"derived-from":"NetworkPolicy","uid":owner["uid"],"name":owner["name"],"namespace":namespace}
    projection = []
    uuids = set()
    for i, s in enumerate(samples):
        need(s["agent"] == local["uid"] and not s["errors"])
        cep = s["cep"]
        cm, cs = cep["metadata"], cep["status"]
        endpoint = unique(s["endpoint"])
        st = endpoint["status"]
        real, desired = st["policy"]["realized"], st["policy"]["spec"]
        ids_ep, ids_cep = (o["external-identifiers"] for o in (st,cs))
        need(set(ids_ep)==set(ids_cep)=={"cni-attachment-id"})
        pod_ref = unique(cm["ownerReferences"])
        cep_owner = (cm["name"] == name and cm["namespace"] == namespace and pod_ref["kind"] == "Pod"
                     and pod_ref["name"] == name and pod_ref["uid"] == uid)
        need(cep_owner and cs["networking"]["node"] == host)
        need(endpoint["id"] > 0 and st["identity"]["id"] > 0 and cs["identity"]["id"] > 0)
        need(real["id"] == st["identity"]["id"] != endpoint["id"])
        attachment = ids_ep["cni-attachment-id"]
        need(ids_cep["cni-attachment-id"] == attachment)
        rules = json.loads(s["repository"]["policy"])
        entries = []
        for obj in rules:
            labels = {q["key"].removeprefix("io.cilium.k8s.policy."):q["value"] for q in obj["Labels"]
                      if q["source"]=="k8s" and q["key"].startswith("io.cilium.k8s.policy.")}
            need(len(labels)==len(obj["Labels"]) and labels == expected)
            need(type(obj["Ingress"]) is bool and type(obj["DefaultDeny"]) is bool)
            subject = {"k8s:io.kubernetes.pod.namespace":namespace, "k8s:"+LABEL:"true"}
            need(obj["Subject"]=={"matchLabels":subject} and not obj["Node"])
            entries.append(dict(policy=alias("NP",labels["uid"]), namespace=alias("NS",namespace),
                                same_labels=labels == expected, subject_matches=True,
                                ingress=obj["Ingress"], default_deny=obj["DefaultDeny"], node=obj["Node"],
                                tier=obj["Tier"], priority=obj["Priority"], verdict=obj["Verdict"],
                                l3_null=obj["L3"] is None, l4_null=obj["L4"] is None))
        if rules:
            need(len(rules)==2 and rules[0].keys()==rules[1].keys() and
                 {k for k in rules[0] if rules[0][k]!=rules[1][k]}=={"Ingress"})
        packets = []
        for raw_flow in s["flows"]:
            flow = raw_flow["flow"]
            src, dst = flow["source"], flow["destination"]
            need(flow["uuid"] not in uuids)
            uuids.add(flow["uuid"])
            need(flow["node_name"].split("/")[-1] == node and flow["time"] == raw_flow["time"])
            need(src["pod_name"] == ids["client"][0] and dst["pod_name"] == name and
                 src["namespace"]==dst["namespace"]==namespace)
            need(flow["IP"]["source"]==ids["client"][2] and flow["IP"]["destination"]==ip)
            tcp = flow["l4"]["TCP"]
            need(tcp["destination_port"] == 8080 and 0 < tcp["source_port"] <= 65535)
            need(flow["verdict"] in ("FORWARDED","DROPPED"))
            if flow["verdict"]=="DROPPED":
                need(flow["traffic_direction"]=="INGRESS" and flow["drop_reason_desc"]=="POLICY_DENIED"
                     and flow["drop_reason"]==133)
            need(dst["ID"]==endpoint["id"])
            need(not {"ingress_denied_by","egress_denied_by","ingressDeniedBy","egressDeniedBy"}.intersection(flow))
            packets.append(dict(dt_ns=ns(flow["time"])-t0, verdict=flow["verdict"],
                                identity=alias("I",dst["identity"]), endpoint=alias("E",dst["ID"]),
                                pod_uid_present=any("pod_uid" in o or "podUid" in o for o in (src,dst)),
                                ingress_denied_by=bool(flow.get("ingress_denied_by") or flow.get("ingressDeniedBy")),
                                egress_denied_by=bool(flow.get("egress_denied_by") or flow.get("egressDeniedBy"))))
        def ip_ok(status):
            return any(a.get("ipv4")==ip for a in status["networking"]["addressing"])
        def quarantine(status):
            return "k8s:"+LABEL+"=true" in status["identity"]["labels"]
        projection.append(dict(
            index=i,start_ns=s["start_ns"]-t0,end_ns=s["end_ns"]-t0,hubble_end_ns=s["hubble_end_ns"]-t0,
            agent=alias("A",s["agent"]), node=alias("N",node), pod_uid=alias("P",uid),
            cep_uid=alias("C",cm["uid"]),cep_rv=alias("R",cm["resourceVersion"]),owner_ok=cep_owner,
            attachment=alias("L",attachment), endpoint=alias("E",endpoint["id"]),cep_endpoint=alias("E",cs["id"]),
            ip_matches=ip_ok(st),cep_ip_matches=ip_ok(cs),external_keys=sorted(ids_ep),
            endpoint_state=st["state"],cep_state=cs["state"],identity=alias("I",st["identity"]["id"]),
            cep_identity=alias("I",cs["identity"]["id"]),endpoint_quarantine=quarantine(st),
            cep_quarantine=quarantine(cs),labels_agree=sorted(st["identity"]["labels"])==sorted(cs["identity"]["labels"]),
            repository=s["repository"]["revision"],spec_revision=desired["policy-revision"],
            realized=real["policy-revision"],enabled=real["policy-enabled"],rules=entries,packets=packets))
    need(len({s["repository"]["policy"] for s in samples if json.loads(s["repository"]["policy"])})==1)
    return dict(schema="diagnostic-2.3/1",scope="pilote-01",source_sha256=PINS,
                t0_width_ns=high-t0,delete_start_ns=m["deletion"]["start_ns"]-t0,
                delete_end_ns=m["deletion"]["end_ns"]-t0,samples=projection)


def check_order(r):
    """Ordre des prédicats de 2.3. Les valeurs hors chemin figurent seulement dans les données."""
    rules = r["rules"]
    flags = dict(
        depot_non_vide=bool(rules),origine=all(x["same_labels"] for x in rules),
        directions=(len(rules)==2 and {q["ingress"] for q in rules}=={True,False}
                    and all(q["default_deny"] and not q["node"] and q["l3_null"] and q["l4_null"] for q in rules)),
        proprietaire=r["owner_ok"],nom_pod=bool({"pod-name","k8s-pod-name"} & set(r["external_keys"])),
        namespace=None,pret=r["endpoint_state"]=="ready",id_local=r["endpoint"]==r["cep_endpoint"],
        ipv4=r["ip_matches"],mode=r["enabled"]=="both",revision=r["realized"]>=r["repository"]>0,
        identite=r["identity"]==r["cep_identity"],intervalle=r["start_ns"]<=r["end_ns"])
    first = None
    status = {}
    for key, value in flags.items():
        if first:
            status[key]="NE"
        else:
            need(value is not None)
            status[key]="OK" if value else "BLOCAGE"
            if not value:
                first=key
    need(first in ("nom_pod","depot_non_vide"))
    return dict(index=r["index"],premier_blocage=first,**status)


def table(out, name, data):
    with (out / name).open("x", encoding="utf-8", newline="") as stream:
        writer=csv.DictWriter(stream, fieldnames=data[0].keys(), lineterminator="\n")
        writer.writeheader()
        writer.writerows(data)


def save(path,obj):
    path.write_text(json.dumps(obj,indent=2,ensure_ascii=False,allow_nan=False)+"\n",encoding="utf-8")


def render(doc,out):
    need(doc["schema"]=="diagnostic-2.3/1" and doc["source_sha256"]==PINS)
    samples=doc["samples"]
    need([r["index"] for r in samples]==list(range(11)))
    results, checks, rules, packets = [], [], [], []
    for r in samples:
        need(r["start_ns"]<=r["end_ns"]<=r["hubble_end_ns"])
        if results:
            need(results[-1]["hubble_end_ns"]<r["start_ns"])
        checks.append(check_order(r))
        data={k:v for k,v in r.items() if k not in ("rules","packets","external_keys")}
        data.update(n_rules=len(r["rules"]),external_keys=",".join(r["external_keys"]))
        results.append(data)
        rules += [dict(index=r["index"],**x) for x in r["rules"]]
        for verdict in ("DROPPED","FORWARDED"):
            flow=[x for x in r["packets"] if x["verdict"]==verdict]
            within=[x for x in flow if doc["t0_width_ns"] < x["dt_ns"] <= 60*NANO]
            packets.append(dict(index=r["index"],verdict=verdict,total=len(flow),window=len(within),
                                pod_uid_present=sum(x["pod_uid_present"] for x in flow),
                                ingress_denied_by=sum(x["ingress_denied_by"] for x in flow),
                                egress_denied_by=sum(x["egress_denied_by"] for x in flow)))
    report=dict(count=len(samples),first_failed_check=dict(Counter(r["premier_blocage"] for r in checks)),
                rules=len(rules),flow_counts={v:{k:sum(r[k] for r in packets if r["verdict"]==v)
                  for k in ("total","window","pod_uid_present","ingress_denied_by","egress_denied_by")}
                  for v in ("DROPPED","FORWARDED")})
    out.mkdir(exist_ok=False)
    save(out/"observations.json",doc)
    save(out/"resume.json",report)
    for name,data in [("echantillons.csv",results),("controles.csv",checks),("regles.csv",rules),("flux.csv",packets)]:
        table(out,name,data)


def main(args):
    if len(args)!=3 or args[0] not in ("--prive","--public"):
        raise ValueError("Mode, source et destination requis")
    mode,src,dst=args
    obj=project(Path(src)) if mode=="--prive" else json.loads(raw(Path(src),PUBLIC))
    render(obj,Path(dst))


if __name__=="__main__":
    try:
        main(sys.argv[1:])
    except (ValueError,TypeError,KeyError,IndexError,OSError) as exc:
        sys.exit("Pièce absente, incohérente ou destination occupée.")

