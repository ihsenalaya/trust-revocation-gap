"""Contrôle public P2 2.4. Aucune importation du collecteur ni du calcul privé."""
from hashlib import sha256
import json
import re


MARGIN = 5_000_000
MAX_WIDTH = 20_000_000_000
HISTORY = {
    "A000001":"2c07058ba4ffc7b061a038de10b7861160c7011b8e94de8d35847ad850351369",
    "A000002":"e2ba54f2dba1fa2b5a259e8fbbc280b23499db109005dfa0acfecf1e47692879",
}


def fingerprint(x):
    return sha256(json.dumps(x, sort_keys=True, separators=(",",":"), allow_nan=False).encode()).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def alias(x, prefix):
    return type(x) is str and re.fullmatch(prefix+r"[0-9]{6}",x) is not None


def positive(x):
    return type(x) is int and x>0


def admitted_pod(p, identity, namespace, selected, container):
    return (p and p["pod"] is True and p["running"] is True and p["deleting"] is False
            and alias(p["rv"],"R") and alias(p["host"],"D") and p["namespace"]==namespace
            and alias(container,"B") and p["container"]==container and p["ready"] is True
            and type(p["restarts"]) is int and p["restarts"]==0 and p["in_running_state"] is True
            and p["label_present"] is selected and p["selected"] is selected and all(p[k]==identity[k] for k in ("uid","name","node","ip")))


def admitted_cep(c,p):
    return (c and c["cep"] is True and c["ready"] is True and c["deleting"] is False
            and alias(c["uid"],"U") and alias(c["rv"],"R")
            and c["owners"]==[dict(pod=True,api_v1=True,uid=p["uid"],name=p["name"])]
            and c["name"]==p["name"] and c["namespace"]==p["namespace"]
            and c["host"]==p["host"] and c["ips"]==[p["ip"]]
            and positive(c["endpoint"]) and positive(c["identity"]) and alias(c["attachment"],"K"))


def admitted_endpoint(ep,p,c):
    if not ep or not (ep["ready"] is True and ep["ips"]==[p["ip"]]
            and alias(ep["attachment"],"K") and ep["attachment"]==c["attachment"]
            and positive(ep["endpoint"]) and ep["endpoint"]==c["endpoint"]
            and positive(ep["identity"]) and positive(ep["realized_identity"])
            and ep["identity"]==ep["realized_identity"]==c["identity"]
            and ep["namespace"] in (None,p["namespace"]) and alias(ep["spec"],"L")
            and ep["spec"]==ep["realized"] and positive(ep["revision"])):
        return False
    # Le nom n'est jamais complété par déduction. Si présent, il ne peut pas contredire le CEP.
    return all(r["name"]==p["name"] and r["namespace"] in (None,p["namespace"]) for r in ep["names"])


def policy_record(policy, row):
    return (row["network_policy"] is True and row["deleting"] is False and row["selector"] is True
            and row["both"] is True and row["ingress_empty"] is True and row["egress_empty"] is True
            and row["known_keys"] is True and alias(row["spec"],"L")
            and all(row[k]==policy[k] for k in ("name","namespace","uid","rv")))


def rules_of(repo,policy):
    """Deux sens d’une même règle. Les origines sont établies avant tout regroupement."""
    entries = repo["rules"]
    if len(entries)!=2 or not alias(repo["rule_set"],"L"):
        return None
    expected = {"name":policy["name"],"namespace":policy["namespace"],
                "uid":policy["uid"],"derived-from":True}
    labels = []
    for r in entries:
        origins = r["origins"]
        if not (len(origins)==len(expected) and dict(origins)==expected
                and all(r[k] is True for k in ("default_deny","node_false","l3_null","l4_null",
                        "subject_exact","quarantined","no_auth","no_log","no_extensions"))
                and r["subject_namespace"]==policy["namespace"] and alias(r["body"],"L")
                and r["tier"]==200 and r["priority"]==r["verdict"]==0 and type(r["ingress"]) is bool):
            return None
        labels.append(dict(name=policy["name"],namespace=policy["namespace"],uid=policy["uid"],
                           network_policy=True,consistent=True,tagged_uid=True,default_deny=True,
                           ingress=r["ingress"],scoped=False))
    left,right = entries
    def body(row):
        return fingerprint({k:v for k,v in row.items() if k!="ingress"})
    if left["ingress"]==right["ingress"] or body(left)!=body(right):
        return None
    return sorted(labels,key=lambda x:not x['ingress'])


def localhost_only(ep, client, local):
    l4 = ep["l4"]
    return (ep["both"] is True and ep["allow_host_only"] is True
            and positive(local) and ep["allow_ingress"]==[local]
            and client["identity"] not in ep["allow_ingress"] and ep["no_egress"] is True
            and l4["incoming"]==1 and l4["tier"]==255 and l4["port"]==0
            and all(l4[k] is True for k in ("no_egress","only_directions","origin_local",
                                           "selector_local","keys","any_protocol","l7_local","rule_keys")))


def snapshot(a, s, raw):
    """Une mesure non admissible laisse un trou explicite à sa position."""
    b,ids,ns,policy = a["liaison"],a["identities"],a["namespace"],a["policy"]
    t,c = ids["target"],ids["client"]
    p,cp,cep,client = s["pod"],s["client_pod"],s["cep"],s["client_cep"]
    ep,repo,listing = s["endpoint"],s["repository"],s["policy_list"]
    initial=b["initial_containers"]
    if not (s["start_ns"] < s["end_ns"] and raw["agent_ok"] is True and raw["errors"]==0 and s["endpoint_recorded"] is True
            and alias(s["agent_uid"],"U") and s["agent_uid"]==b["agent_uid"] and b["node"]==t["node"]
            and admitted_pod(p,t,ns,bool(policy),initial["target"])
            and admitted_pod(cp,c,ns,False,initial["client"])
            and admitted_cep(cep,p) and admitted_cep(client,cp)
            and p["ip"]!=cp["ip"] and (p["host"]!=cp["host"] or cep["endpoint"]!=client["endpoint"])
            and s["node_ip"]==p["host"] and (t["node"]==c["node"])==(p["host"]==cp["host"])
            and len({p["uid"],cp["uid"],cep["uid"],client["uid"],s["agent_uid"]})==5
            and cep["attachment"]!=client["attachment"] and admitted_endpoint(ep,p,cep)
            and listing and listing["complete"] is True and repo and positive(repo["revision"])
            and ep["revision"]==repo["revision"]):
        return None
    if policy:
        if not (policy["namespace"]==ns and alias(policy["uid"],"U") and alias(policy["rv"],"R")
                and alias(policy["name"],"P") and len(listing["items"])==1
                and policy_record(policy,listing["items"][0])
                and b["active_spec"]==listing["items"][0]["spec"]
                and localhost_only(ep,client,b["host_identity"])):
            return None
        rules = rules_of(repo,policy)
        if not rules:
            return None
    else:
        if listing["items"] or repo["rules"] or ep["both"] or ep["disabled"] is not True or b["active_spec"] is not None:
            return None
        rules = []
    return dict(start_ns=s["start_ns"],end_ns=s["end_ns"],agent_uid=s["agent_uid"],
                node=t["node"],dest_uid=t["uid"],dest_ip=t["ip"],dest_rv=p["rv"],
                cep_uid=cep["uid"],cep_rv=cep["rv"],endpoint=ep["endpoint"],
                identity=ep["identity"],attachment=ep["attachment"],host=s["node_ip"],
                client_uid=c["uid"],client_rv=cp["rv"],client_host=cp["host"],
                client_cep_uid=client["uid"],client_cep_rv=client["rv"],
                client_endpoint=client["endpoint"],client_identity=client["identity"],
                client_attachment=client["attachment"],revision=repo["revision"],
                realized=ep["revision"],policy_uid=policy["uid"] if policy else None,
                policy_rv=policy["rv"] if policy else None,rule_set=repo["rule_set"],rules=rules,
                policy_spec=listing["items"][0]["spec"] if policy else None)


def inspect_samples(a):
    b = a["liaison"]
    require(b["schema"]=="p2-binding/1" and len(b["samples"])==len(a["samples"]),
            "population des réalisations")
    require(alias(a["namespace"],"Z") and a["identities"]==a["identities_after"]==a["identities_final"]
            and a["agent_unchanged"] is True, "identités non continues")
    sequence = []
    previous = None
    for i,(s,raw) in enumerate(zip(b["samples"],a["samples"])):
        require(type(s["index"]) is int and s["index"]==i and type(s["start_ns"]) is int
                and type(s["end_ns"]) is int and s["start_ns"]==raw["start_ns"]
                and s["end_ns"]==raw["end_ns"] and s["start_ns"]<=s["end_ns"]
                and (previous is None or s["start_ns"]>=previous), "ordre des mesures")
        previous=s["end_ns"]
        sequence.append(snapshot(a,s,raw))
    return sequence


def realiser(attempt):
    """Construire le champ public avant sérialisation. Les témoins n'ont aucune règle."""
    if not attempt.get("policy") or attempt.get("t0") is None:
        return []
    return [s for s in inspect_samples(attempt) if s is not None]


def bind_packet(a,event,raw):
    src,dst=raw["source"],raw["destination"]
    i=raw["index"]
    require(type(i) is int and 0<=i<len(a["samples"]) and raw["event_id"]==event["event_id"]
            and alias(event["event_id"],"H") and type(event["time_ns"]) is int
            and event["time_ns"]<=a["samples"][i]["hubble_end_ns"]
            and event["source_identity"]==src["identity"] and event["identity"]==dst["identity"]
            and event["endpoint"]==dst["endpoint"] and event["endpoint_explicit"] is positive(dst["endpoint"]),
            "origine de paquet incohérente")
    for role,side,key in (("client",src,"source"),("target",dst,"dest")):
        ref=a["identities"][role]
        require(side["name"]==ref["name"] and side["namespace"]==a["namespace"]
                and side["uid"] in (None,ref["uid"]) and event[key+"_uid_explicit"] is (side["uid"] is not None)
                and event[key+"_uid"]==ref["uid"] and event[key+"_ip"]==ref["ip"], "trajet du paquet")


def verifier(attempt):
    """Recalculer sans accéder aux originaux. Les deux pièces anciennes restent figées."""
    ident=attempt["id"]
    if ident in HISTORY and fingerprint(attempt)==HISTORY[ident]:
        return dict(realizations=attempt["realizations"],events=attempt["events"],
                    samples=[None]*len(attempt["samples"]),historical=True)
    require(attempt.get("origin",{}).get("version")!="2.3-kind", "ancienne observation modifiée")
    if attempt.get("t0") is None:
        require(not attempt["events"] and not attempt["realizations"] and not attempt["policy"]
                and not attempt["deletion"], "preuve réseau sans déclenchement")
        return dict(realizations=[],events=[],samples=[None]*len(attempt["samples"]))
    try:
        series=inspect_samples(attempt)
        realizations = [s for s in series if s] if attempt["policy"] else []
        count=len(attempt["samples"]) if attempt["policy"] else 0
        observations=attempt["observation_counts"]
        require(fingerprint(realizations)==fingerprint(attempt["realizations"])
                and len(realizations)==observations["realized"]
                and count-len(realizations)==observations["realization_rejected"], "preuve de réalisation différente")
        evidence=attempt["liaison"]["packets"]
        events=attempt["events"]
        require(len(evidence)==len(events)==len({e["event_id"] for e in events}),"population de paquets")
        for e,raw in zip(events,evidence):
            bind_packet(attempt,e,raw)
        return dict(realizations=realizations,events=events,samples=series,
                    _events={e["event_id"]:fingerprint(e) for e in events}, _attempt=ident,
                    _source_ids={x["event_id"]:x["source"].get("endpoint") for x in evidence})
    except (TypeError,KeyError,AttributeError,IndexError) as exc:
        raise ValueError("preuve de liaison incomplète") from exc


def pair(event,attempt,verified):
    if verified.get("_attempt")!=attempt["id"] or verified.get("_events",{}).get(event["event_id"])!=fingerprint(event):
        return None
    t=event["time_ns"]
    if not (attempt["t0"][1]<t<=attempt["t0"][0]+60_000_000_000 and event["protocol"]=="TCP"
            and event["dest_port"]==8080 and positive(event["source_port"]) and event["source_port"]<65536
            and event["node"]==attempt["identities"]["target"]["node"] and event["ambiguous"] is False
            and event["endpoint_explicit"] is True and positive(event["endpoint"])
            and positive(event["source_identity"]) and positive(event["identity"])):
        return None
    samples=verified["samples"]
    for i,(left,right) in enumerate(zip(samples,samples[1:])):
        if not left or not right:
            continue
        if not (left["end_ns"]+MARGIN<=t<=right["start_ns"]-MARGIN
                and right["end_ns"]-left["start_ns"]<=MAX_WIDTH):
            continue
        if not all(left[k]==right[k] for k in left if k not in ("start_ns","end_ns")):
            return None
        if (event["source_identity"],event["identity"],event["endpoint"])!=(
                left["client_identity"],left["identity"],left["endpoint"]):
            return None
        source_endpoint=verified["_source_ids"][event["event_id"]]
        if source_endpoint is not None and not (positive(source_endpoint) and source_endpoint==left["client_endpoint"]):
            return None
        return i,left,right
    return None


def encadrer(event,attempt,verified):
    """Renvoyer uniquement une attribution issue de deux mesures consécutives du même état."""
    policy=attempt["policy"]
    if not policy or not attempt.get("deletion") or event["verdict"]!="DROPPED" or event["direction"]!="INGRESS" or (
            event["reason"]!="POLICY_DENIED" or event["conflicting_direction"] is not False):
        return None
    bracket=pair(event,attempt,verified)
    if not bracket:
        return None
    index,left,right=bracket
    if policy["creation_ns"][1]>left["start_ns"] or right["end_ns"]>attempt["deletion"]["start_ns"]:
        return None
    rules=event["denied_rules"]
    tagged=event["policy_uid"] is not None
    if len(rules)>1 or (tagged and (not rules or event["policy_uid"]!=policy["uid"])):
        return None
    for r in rules:
        if not (r["consistent"] is True and r["network_policy"] is True and r["name"]==policy["name"]
                and r["namespace"]==policy["namespace"] and r["tagged_uid"] is tagged
                and r["uid"] in ((policy["uid"],) if tagged else (None,policy["uid"]))):
            return None
    return dict(method="direct" if tagged else "independent",policy_uid=left["policy_uid"],
                brackets_ns=[[s["start_ns"],s["end_ns"]] for s in (left,right)],
                repository_revision=left["revision"],realized_revision=left["realized"],
                sample_indices=[index,index+1])


def transmission(event,attempt,verified):
    return bool(not attempt["policy"] and event["verdict"]=="FORWARDED" and
                pair(event,attempt,verified))
