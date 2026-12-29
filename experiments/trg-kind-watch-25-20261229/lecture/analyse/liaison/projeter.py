"""Projection à liste blanche des observations 2.5, sans attribution ni décision.

Appel dans l'espace d'alias de la tentative après la projection initiale des flux.
Les adresses des nœuds ont leur propre espace, distinct des adresses des pods.
"""
import hashlib
import json


LOCAL = "reserved:io.cilium.policy.derived-from=allow-localhost-ingress"
HOST = "&LabelSelector{MatchLabels:map[string]string{reserved:host: ,},MatchExpressions:[]LabelSelectorRequirement{},}"
ROLE = "trustgap.io/quarantined"
NS = "k8s:io.kubernetes.pod.namespace"
SELECT = "k8s:" + ROLE


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def decode(value):
    def pairs(xs):
        if len(xs) != len(dict(xs)):
            raise ValueError("clé en double")
        return dict(xs)
    return json.loads(value, object_pairs_hook=pairs) if type(value) is str else value


def integer(x):
    return x if type(x) is int else None


def token(a, group, x):
    if group in ("identity","endpoint"):
        return a(group,x) if type(x) is int and x>0 else None
    return a(group,x) if type(x) is str and x.strip() else None


def field(obj,key):
    first,*rest = key.split("_")
    return obj.get(key,obj.get(first+"".join(x.title() for x in rest)))


def metadata(a,m):
    return dict(uid=token(a,"U",m.get("uid")),rv=token(a,"R",m.get("resourceVersion")),
                namespace=token(a,"Z",m.get("namespace")),name=token(a,"P",m.get("name")),
                deleting=m.get("deletionTimestamp") is not None)


def pod(a,p):
    m,s = p["metadata"],p["status"]
    [cs] = s["containerStatuses"]
    return dict(metadata(a,m),pod=p["kind"]=="Pod",
                container=token(a,"B",cs.get("containerID")), ready=cs.get("ready") is True,
                restarts=integer(cs.get("restartCount")),in_running_state="running" in cs.get("state",{}),
                label_present=ROLE in m.get("labels",{}), node=token(a,"N",p["spec"].get("nodeName")),
                host=token(a,"D",s.get("hostIP")),ip=token(a,"I",s.get("podIP")),
                running=s.get("phase")=="Running", selected=m.get("labels",{}).get(ROLE)=="true")


def network(a,net):
    return [token(a,"I",x["ipv4"]) for x in net.get("addressing",[]) if x.get("ipv4")]


def cep(a,p):
    m,s = p["metadata"],p["status"]
    owners = [dict(pod=r.get("kind")=="Pod",api_v1=r.get("apiVersion")=="v1",uid=token(a,"U",r.get("uid")),
                   name=token(a,"P",r.get("name"))) for r in m.get("ownerReferences",[])]
    return dict(metadata(a,m),cep=p.get("kind")=="CiliumEndpoint",owners=owners,
                ready=s.get("state")=="ready",endpoint=token(a,"endpoint",s.get("id")),
                identity=token(a,"identity",s.get("identity",{}).get("id")),
                host=token(a,"D",s.get("networking",{}).get("node")),ips=network(a,s.get("networking",{})),
                attachment=token(a,"K",s.get("external-identifiers",{}).get("cni-attachment-id")))


def directional(a,r):
    expected = {"io.cilium.k8s.policy."+k:k for k in ("name","uid","namespace","derived-from")}
    origins = []
    for item in r.get("Labels",r.get("labels",[])):
        if type(item) is str and item.startswith("k8s:") and "=" in item:
            k,v = item[4:].split("=",1)
        elif type(item) is dict and item.get("source")=="k8s":
            k,v = item["key"],item["value"]
        else:
            k,v = None,None
        short = expected.get(k,"other")
        tag = {"name":"P","namespace":"Z","uid":"U"}.get(short)
        origins.append([short,token(a,tag,v) if tag else short=="derived-from" and v=="NetworkPolicy"])
    subject = r.get("Subject",{})
    labels = subject.get("matchLabels",{})
    equivalence = encode({k:v for k,v in r.items() if k != "Ingress"})
    return dict(origins=origins, body=token(a,"L",equivalence),
                subject_namespace=token(a,"Z",labels.get(NS)),
                subject_exact=set(subject)=={"matchLabels"} and set(labels)=={NS,SELECT},
                quarantined=labels.get(SELECT)=="true",ingress=r.get("Ingress") is True
                if type(r.get("Ingress")) is bool else None, default_deny=r.get("DefaultDeny") is True,
                node_false=r.get("Node") is False, l3_null="L3" in r and r["L3"] is None,
                l4_null="L4" in r and r["L4"] is None, tier=integer(r.get("Tier")),
                priority=integer(r.get("Priority")),verdict=integer(r.get("Verdict")),
                no_auth=r.get("Authentication") is None, no_log=r.get("Log")=={},
                no_extensions=set(r)=={"Tier","Priority","Authentication","Log","Subject",
                    "L3","L4","Labels","DefaultDeny","Verdict","Ingress","Node"})


def repository(a,repo):
    rows = decode(repo["policy"])
    # Le dépôt vide peut être sérialisé par Cilium comme null. Le champ
    # doit exister et la révision reste contrôlée sur les deux mesures.
    if rows is None:
        rows = []
    if type(rows) is not list:
        raise ValueError("dépôt mal formé")
    return dict(revision=integer(repo.get("revision")),rules=[directional(a,r) for r in rows],
                rule_set=a("L",tuple(sorted(map(encode,rows)))))


def policies(a,listing):
    items = []
    for obj in listing["items"]:
        spec = obj["spec"]
        directions = spec.get("policyTypes",[])
        items.append(dict(metadata(a,obj["metadata"]),network_policy=obj.get("kind","NetworkPolicy")=="NetworkPolicy",
                          selector=spec.get("podSelector")=={"matchLabels":{ROLE:"true"}},
                          both=sorted(directions)==["Egress","Ingress"],
                          ingress_empty=not spec.get("ingress"),egress_empty=not spec.get("egress"),
                          known_keys=set(spec)<={"podSelector","policyTypes","ingress","egress"},
                          spec=a("L",encode(spec))))
    return dict(complete=listing.get("kind")=="NetworkPolicyList" and bool(listing["metadata"].get("resourceVersion"))
                and not listing["metadata"].get("continue"),items=items)


def local_l4(l4):
    incoming = l4.get("ingress",[])
    info = dict(incoming=len(incoming),no_egress=l4.get("egress")==[],only_directions=set(l4)=={"ingress","egress"})
    if len(incoming)!=1:
        return info
    row = incoming[0]
    rule = decode(row.get("rule",{}))
    info.update(origin_local=row.get("derived-from-rules")==[[LOCAL]],
                selector_local=row.get("rules-by-selector")=={HOST:[[LOCAL]]},
                keys=set(row)=={"derived-from-rules","rules-by-selector","rule"},
                tier=integer(rule.get("tier")), port=integer(rule.get("port")), any_protocol=rule.get("protocol")=="ANY",
                l7_local=rule.get("l7-rules")==[{HOST:{"priority":10}}],
                rule_keys=set(rule)=={"tier","port","protocol","l7-rules"})
    return info


def endpoint(a,raw):
    if isinstance(raw,list):
        [raw] = raw
    s = raw["status"]
    ext = s["external-identifiers"]
    p = s["policy"]
    realized = p["realized"]
    pod_values = []
    if "k8s-namespace" in ext and not ext["k8s-namespace"]:
        raise ValueError("espace de noms vide")
    for field_name in ("k8s-pod-name","pod-name"):
        value = ext.get(field_name)
        if field_name in ext:
            if not value or value.startswith("/"):
                raise ValueError("nom de pod contradictoire")
            ns,_,name = value.rpartition("/")
            pod_values.append(dict(namespace=token(a,"Z",ns),name=token(a,"P",name)))
    allow = realized.get("allowed-ingress-identities")
    l4 = realized.get("l4",{})
    if realized.get("policy-enabled")=="none" and (l4 is None or
            isinstance(l4,dict) and l4.get("ingress",[]) is None):
        # Cilium peut omettre la table L4 d’un endpoint sans politique.
        layer=dict(incoming=None,no_egress=None,only_directions=None)
    else:
        layer=local_l4(l4)
    return dict(endpoint=token(a,"endpoint",raw.get("id")),ready=s.get("state")=="ready",
                attachment=token(a,"K",ext.get("cni-attachment-id")), names=pod_values,
                namespace=token(a,"Z",ext.get("k8s-namespace")),ips=network(a,s["networking"]),
                identity=token(a,"identity",s["identity"].get("id")),
                realized_identity=token(a,"identity",realized.get("id")),
                revision=integer(realized.get("policy-revision")),
                spec=a("L",encode(p["spec"])) if "spec" in p else None,
                realized=a("L",encode(realized)),both=realized.get("policy-enabled")=="both",
                disabled=realized.get("policy-enabled")=="none",
                allow_ingress=[token(a,"identity",x) for x in (allow or [])],
                allow_host_only=type(allow) is list and len(allow)==1 and integer(allow[0])==1,
                no_egress="allowed-egress-identities" in realized and realized["allowed-egress-identities"] in (None,[]),
                l4=layer)


def project_sample(a,s,i):
    row = dict(index=i,start_ns=a.rel(s["start_ns"]),end_ns=a.rel(s["end_ns"]),
               agent_uid=token(a,"U",s.get("agent")),node_ip=token(a,"D",s.get("node_ip")),
               endpoint_recorded="endpoint" in s)
    for k,fn in (("pod",pod),("client_pod",pod),("cep",cep),("client_cep",cep),
                 ("repository",repository),("endpoint",endpoint),("policy_list",policies)):
        try:
            row[k] = fn(a,s[k])
        except (ValueError,TypeError,KeyError,AttributeError,IndexError):
            row[k] = None
    return row


def packet_side(a,side):
    value=side.get("ID",side.get("id"))
    # Une valeur invalide reste distincte d’un ID absent ou non communiqué (0).
    eid=token(a,"endpoint",value) if value is None or type(value) is int and value>=0 else -1
    return dict(name=token(a,"P",field(side,"pod_name")),namespace=token(a,"Z",side.get("namespace")),
                uid=token(a,"U",field(side,"pod_uid")),identity=token(a,"identity",side.get("identity")),
                endpoint=eid)


def projeter(alias,samples,meta,active,ids,*,events,before=None):
    """Ajouter les deux champs de provenance Hubble aux événements 2.5, sans inférer d'UID."""
    a = alias
    local = meta.get("cilium",{}).get("local",{})
    initial={}
    for obj in (before or {}).get("pods",{}).get("items",[]):
        m=obj["metadata"]
        for role in ("target","client"):
            if role in ids and token(a,"U",m.get("uid"))==ids[role]["uid"]:
                if role in initial:
                    raise ValueError("conteneur initial ambigu")
                [cs]=obj["status"]["containerStatuses"]
                initial[role]=token(a,"B",cs.get("containerID"))
    projected = dict(schema="p2-binding/1",agent_uid=token(a,"U",local.get("uid")),
                     initial_containers=initial,active_spec=a("L",encode(active["spec"])) if active else None,
                     node=token(a,"N",local.get("node")),host_identity=a("identity",1),
                     samples=[project_sample(a,s,i) for i,s in enumerate(samples)], packets=[])
    indexed = {e["event_id"]:e for e in events}
    if len(indexed)!=len(events):
        raise ValueError("événements Hubble dupliqués")
    for i,s in enumerate(samples):
        for raw in s.get("flows",[]):
            f = raw.get("flow",raw)
            key = f.get("uuid") or "sha256:"+hashlib.sha256(encode(f).encode()).hexdigest()
            eid = a("H",key)
            e = indexed.pop(eid,None)
            if e is None:
                continue
            src = packet_side(a,f.get("source",{}))
            dst = packet_side(a,f.get("destination",{}))
            e["source_identity"] = src["identity"]
            # L’alias numérique réservé à zéro ne peut jamais fournir une
            # preuve positive d’identité ou d’endpoint pour la destination.
            side = f.get("destination",{})
            if integer(side.get("ID",side.get("id")))==0:
                e["endpoint"] = None
            if integer(side.get("identity"))==0:
                e["identity"] = None
            e["endpoint_explicit"] = dst["endpoint"] is not None
            projected["packets"].append(dict(event_id=eid,index=i,source=src,destination=dst))
    if indexed:
        raise ValueError("événements sans mesure Hubble")
    return projected
