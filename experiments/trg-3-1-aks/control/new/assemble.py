"""Assemblage en mémoire de pièces privées. Ni réseau ni décision d'admission.

Utiliser le répertoire control approuvé dans sys.path. Les entrées GET sont des objets
de la session d'acquisition elle-même. La vérification de leur provenance, de leurs
empreintes et de leur fraîcheur reste à la charge de l'autorité qui signe l'index.
"""
import re
from urllib.parse import urlsplit

import admit as a


class Gap(Exception):
    """Le renseignement requis n'a pas été fourni."""


def need(test):
    if not test:
        raise ValueError("contradiction")


def obj(v):
    need(type(v) is dict)
    return v


def at(m, k):
    if k not in obj(m):
        raise Gap()
    return m[k]


def fields(m, keys):
    return {k: m[k] for k in keys if k in obj(m)}


def clone(v):
    return a.decode(a.pack(obj(v)))


def same(x, y):
    return a.pack(x) == a.pack(y)


def guid(s):
    need(type(s) is str)
    return a.uuid(s.lower())


def campaign_scope(doc):
    value = at(doc, "id")
    parts = value.split("/")
    need(len(parts) == 5)
    root = "/subscriptions/" + guid(parts[2]) + "/resourceGroups/rg-" + a.CAMPAIGN
    a.eq(value, root)
    return root


def group_from(lab, identity):
    data = clone(at(lab, "group.json"))
    scope = campaign_scope(data)
    if "subscription_id" in identity:
        a.eq(scope.split("/")[2], guid(identity["subscription_id"]))
    need(data["tags"]["campaign"] == a.CAMPAIGN and data["location"] == a.REGION)
    return data


def arm_path(root, provider):
    return root + "/providers/" + provider


def append_role(raw, scope, rg_read=False):
    """Le GET doit viser le groupe, même si l'ID retourné est canonique abonnement."""
    import hashlib
    import uuid
    key = hashlib.sha256((scope + "/append-verify").encode()).digest()[:16]
    expected_guid = str(uuid.UUID(bytes_le=key))
    suffix = "Microsoft.Authorization/roleDefinitions/" + expected_guid
    scoped = arm_path(scope, suffix)
    canonical = arm_path(scope.split("/resourceGroups/",1)[0],suffix)
    if rg_read:
        need(type(raw["status"]) is int and raw["status"]==200)
        a.eq(raw["path"],scoped+"?api-version=2022-04-01")
        need(type(raw["body"]) is bytes and 0<len(raw["body"])<=2**20)
        raw = a.decode(raw["body"])
        a.eq(raw["id"],canonical)
        if "name" in raw:
            need(guid(raw["name"])==expected_guid)
    else:
        # Le GET du groupe est réalisé dans facts.Facts.append_role.
        a.eq(raw["id"],canonical)
    p = raw["properties"]
    need(p["roleName"] == a.CAMPAIGN + "-append-verify" and p["type"]=="CustomRole")
    need([v.lower() for v in p["assignableScopes"]] == [scope.lower()])
    need(type(p["permissions"]) is list and len(p["permissions"])==1)
    item = obj(p["permissions"][0])
    need(item["actions"]==[] and item["notActions"]==[] and item["notDataActions"]==[])
    need(type(item["dataActions"]) is list and len(item["dataActions"])==2 and
         {v.lower() for v in item["dataActions"]} ==
         {"microsoft.storage/storageaccounts/blobservices/containers/blobs/"+k for k in ("read","write")})
    need(not item.get("condition") and not item.get("conditionVersion"))
    row = fields(item,("actions","dataActions","notActions","notDataActions"))
    clean = fields(p,("roleName","type","assignableScopes"))
    clean["permissions"] = [row]
    return dict(id=raw["id"],properties=clean)


def authoritative_role(lab, other, scope):
    if "role_read" in other:
        live = append_role(other["role_read"],scope,rg_read=True)
        if "append-role.json" in lab:
            original = append_role(lab["append-role.json"],scope)
            need(same(live["properties"],original["properties"]))
        return live
    return append_role(at(lab,"append-role.json"),scope)


class ActorView:
    verified = False

    def __init__(self, value):
        self.value = value

    def get(self, name):
        need(name == "identity.json")
        return self.value


class ActorGate:
    # Réutilise les règles nominales et le calcul des chemins sans évaluer une admission.
    actor = a.Gate.actor
    ids = a.Gate.ids
    science = False
    phase = "initial"

    def __init__(self, value):
        self.r = ActorView(value)


def actor(identity, files):
    if not identity:
        raise Gap()
    data = fields(identity, ("subscription_id", "tenant_id", "actor_id", "environmentName",
                             "state", "name", "phase", "mode", "campaign", "append_role_guid"))
    for key in ("subscription_id", "tenant_id", "actor_id"):
        data[key] = guid(at(data, key))
    ActorGate(data).actor()
    if "group.json" in files:
        a.eq(campaign_scope(files["group.json"]).split("/")[2], data["subscription_id"])
    if "append-role.json" in files:
        found = guid(files["append-role.json"]["id"].rsplit("/", 1)[-1])
        if "append_role_guid" in data:
            need(guid(data["append_role_guid"]) == found)
        data["append_role_guid"] = found
    if "append_role_guid" in data:
        data["append_role_guid"] = guid(data["append_role_guid"])
        ActorGate(data).ids()
    return data


def get_header(headers, key):
    hits = [v for k, v in obj(headers).items() if k.lower() == key]
    if not hits:
        raise Gap()
    need(len(hits) == 1 and type(hits[0]) is str and hits[0].strip() == hits[0])
    return hits[0]


def validate_blob(raw, account):
    need(account in (a.A, a.B))
    address = at(raw, "url")
    need(type(address) is str and address.isascii() and len(address) <= 2048)
    parts = urlsplit(address)
    host = account + ".blob.core.windows.net"
    need(address == "https://" + host + parts.path)
    need(re.fullmatch(r"/evidence/[A-Za-z0-9._/-]+", parts.path))
    need(not set(parts.path[1:].split("/")).intersection(("", ".", "..")))
    need(type(at(raw, "status")) is int and raw["status"] == 200)
    headers = at(raw, "headers")
    normalized = {k.lower() for k in obj(headers)}
    need(len(normalized) == len(headers) and "content-range" not in normalized)
    payload = at(raw, "body")
    need(type(payload) is bytes and 0 < len(payload) <= 16 * 1024**2 and a.sha(payload) == a.PLAN)
    if "content-length" in normalized:
        need(get_header(headers, "content-length") == str(len(payload)))
    encrypted = get_header(headers, "x-ms-server-encrypted").lower()
    need(encrypted in ("true", "false"))
    req = get_header(headers, "x-ms-request-id")
    need(re.fullmatch("[a-zA-Z0-9-]{8,128}", req))
    proof = dict(account=account, status=raw["status"], path_sha256=a.sha(parts.path.encode()),
                 body_sha256=a.sha(payload), bytes=len(payload), serverEncrypted=(encrypted=="true"),
                 request_sha256=a.sha(req.encode()))
    return proof, payload


def read_blob(blobs, account):
    need(type(blobs) is list)
    expected = account + ".blob.core.windows.net"
    hits = [entry for entry in blobs if urlsplit(at(entry, "url")).hostname == expected]
    if not hits:
        raise Gap()
    need(len(hits) == 1)
    return validate_blob(hits[0], account)


def tfstate(raw):
    need(raw["account"] == a.A and raw["container"] == "tfstate")
    need(raw["authentication"] == "Entra" and type(raw["effective_writers"]) is list)
    writers = [guid(s) for s in raw["effective_writers"]]
    need(len(writers) == len(set(writers)))
    return dict(account=raw["account"], container=raw["container"], authentication=raw["authentication"],
                effective_writers=writers, evidence_sha256=a.digest(raw["evidence_sha256"]))


def account_bundle(lab, files, scope):
    values = at(lab, "accounts.json")["accounts"]
    need(type(values) is list and len(values) == 2 and {v["name"] for v in values} == {a.A, a.B})
    result = []
    for key, name, letter in (("primary", a.A, "a"), ("secondary", a.B, "b")):
        account = clone(next(entry for entry in values if entry["name"] == name))
        a.eq(account["id"], arm_path(scope, "Microsoft.Storage/storageAccounts/" + name))
        need(account["tags"]["campaign"] == a.CAMPAIGN)
        if key + ".json" in lab:
            need(same(lab[key + ".json"], account))
        areas = obj(account["containers"])
        for cname, container in areas.items():
            need(cname in ("evidence","tfstate","source","state"))
            need(not set(obj(container)).intersection(("authentication","effective_writers","serverEncrypted")))
            original = lab.get(key+"-"+cname+".json")
            if original is not None:
                for k, v in obj(original).items():
                    need(k in container and same(container[k], v))
        if key+"-retention.json" in lab:
            for k, v in obj(lab[key+"-retention.json"]).items():
                if "evidence" in areas:
                    need(k in areas["evidence"] and same(areas["evidence"][k], v))
        if "evidence" in areas and letter+"-blob.json" in files:
            areas["evidence"]["serverEncrypted"] = files[letter+"-blob.json"]["serverEncrypted"]
        if name == a.A and "tfstate" in areas and "tfstate-evidence.json" in files:
            areas["tfstate"].update(fields(files["tfstate-evidence.json"], ("authentication","effective_writers")))
        result.append(account)
    return {"accounts":result}


def ownership(lab, regional, scope):
    listing = clone(at(lab, "lab-resources.json"))
    need(listing["campaign"] == a.CAMPAIGN and listing["nextLink"] is None)
    paths = [row["id"].lower() for row in listing["resources"]]
    need(len(set(paths)) == len(paths))
    need(all(p.startswith(scope.lower()+"/providers/") for p in paths))
    if "ownership.json" in regional:
        linked = clone(regional["ownership.json"])
        for key in ("resources","campaign","nextLink"):
            need(same(listing[key],linked[key]))
        listing["nodes_group_http"] = linked["nodes_group_http"]
        if "nodes_managed_by" in linked:
            a.eq(linked["nodes_managed_by"], arm_path(scope,"Microsoft.ContainerService/managedClusters/aks-trg31-19d3b7b"))
            need(listing["nodes_group_http"] == 200)
            listing["nodes_managed_by"] = linked["nodes_managed_by"]
        if "nodes-group.json" in regional:
            need(listing["nodes_group_http"] == regional["nodes-group.json"]["http"])
    else:
        listing["nodes_group_http"] = at(regional, "nodes-group.json")["http"]
    need(type(listing["nodes_group_http"]) is int and listing["nodes_group_http"] in (200, 404))
    return listing


def network(reservation, comparison):
    need(comparison["campaign"] == a.CAMPAIGN and comparison["nextLink"] is None)
    need(comparison["requested"] == {k:a.NETWORK[k] for k in ("vnet","pods","services")})
    digest = a.digest(at(reservation, "comparison_sha256"))
    need(digest == a.sha(a.pack(comparison)))
    need(reservation["campaign"] == a.CAMPAIGN and reservation["reserved"] == a.NETWORK)
    need("networks" not in reservation and reservation.get("nextLink") is None)
    result = dict(campaign=reservation["campaign"], reserved=reservation["reserved"],
                  nextLink=comparison["nextLink"], comparison_sha256=digest)
    # Une liste absente ou non vide interdit de transmettre un constat favorable.
    for field in ("peerings","foreign_routes","gateways","foreign_links","exposed_services"):
        need(at(reservation,field) == [])
        result[field] = reservation[field]
    return result

def assignment(text, key):
    # Lecture limitée aux affectations simples des fichiers figés déjà approuvés.
    # Une syntaxe différente ou une seconde affectation désactive cette projection.
    hit = re.findall(r"(?m)^[ \t]*"+re.escape(key)+r"[ \t]*=[ \t]*([^=\r\n][^\r\n]*)$", text)
    need(len(hit) == 1)
    return hit[0].strip()


def literal(text, key):
    raw = assignment(text, key)
    need(re.fullmatch(r'"[^"\r\n\\]+"', raw))
    return raw[1:-1]


def number(text, key):
    value = assignment(text, key)
    need(re.fullmatch("[1-9][0-9]{0,5}", value))
    return int(value)


def target(files, sources):
    identity = at(files, "identity.json")
    at(identity,"append_role_guid")
    ids = ActorGate(identity).ids()
    a.eq(ids["group_id"], campaign_scope(at(files,"group.json")))
    a.eq(ids["append_role_id"], at(files,"append-role.json")["id"])
    a.eq(ids["registry_id"], at(files,"acr.json")["id"])
    plan = sources.get("plan.jsonl")
    if plan is None:
        plan = files.get("a-plan.jsonl", files.get("b-plan.jsonl"))
    if plan is None:
        raise Gap()
    need(type(plan) is bytes and a.sha(plan)==a.PLAN)
    modules, texts = {}, {}
    for key in ("admission.tf","cluster.tf","versions.tf","identity.tf"):
        content = at(sources, "terraform/cluster/" + key)
        need(type(content) is bytes and 0<len(content)<2**20)
        modules[key] = a.sha(content)
        texts[key] = content.decode("utf-8-sig").replace("\r\n","\n")
    locals_text = texts["admission.tf"].split("\n}", 1)[0]
    # Only the tags map may duplicate campaign in this exact pinned locals block.
    tags = re.findall(r"(?ms)^  tags += \{\n(.*?)^  \}$", locals_text)
    need(len(tags)==1 and assignment(tags[0],"campaign")=="local.campaign")
    locals_text=locals_text.replace(tags[0],"",1)
    cluster = texts["cluster.tf"]
    need(locals_text.strip().startswith("locals {"))
    campaign = literal(locals_text,"campaign")
    need(campaign == a.CAMPAIGN and literal(locals_text, "location") == a.REGION)
    for key, expected in (("aks","aks-trg31-19d3b7b"),("registry","trg31img19d3b7b261229"),
                          ("rg","rg-${local.campaign}"),("network","vnet-${local.campaign}")):
        need(literal(locals_text,key)==expected)
    for key, value in (("kubernetes_version","local.ver"), ("orchestrator_version","local.ver"),
                       ("vm_size","local.vm"), ("node_resource_group","local.node_rg"),
                       ("address_space","[local.vnet_cidr]"), ("address_prefixes","[local.subnet_cidr]"),
                       ("pod_cidr","local.pod_cidr"), ("service_cidr","local.svc_cidr"),
                       ("dns_service_ip","local.dns"), ("private_cluster_enabled","true"),
                       ("private_cluster_public_fqdn_enabled","false"), ("local_account_disabled","true"),
                       ("network_data_plane",'"cilium"'), ("network_policy",'"cilium"'),
                       ("network_plugin",'"azure"'), ("network_plugin_mode",'"overlay"'),
                       ("workload_identity_enabled","true"), ("node_public_ip_enabled","false")):
        need(assignment(cluster,key)==value)
    compute = dict(vm_size=literal(locals_text,"vm"), node_count=number(cluster,"node_count"),
                   max_pods=number(cluster,"max_pods"), kubernetes=literal(locals_text,"ver"),
                   os_sku=literal(cluster,"os_sku"), tier=literal(cluster,"sku_tier"),
                   os_disk_gib=number(cluster,"os_disk_size_gb"),
                   snat_ips=number(cluster,"managed_outbound_ip_count"),
                   node_resource_group=literal(locals_text,"node_rg").replace("${local.campaign}",campaign))
    net = {k:literal(locals_text,v) for k,v in (("vnet","vnet_cidr"), ("nodes","subnet_cidr"),
                                               ("pods","pod_cidr"),("services","svc_cidr"),("dns","dns"))}
    need(compute == a.COMPUTE and net == a.NETWORK)
    return dict(ids, campaign=campaign, location=literal(locals_text,"location"),
                compute=compute, network=net, modules=modules, plan_sha256=a.sha(plan))


def cluster(raw, presence, scope):
    # target-presence.json ne contient pas les profils nécessaires à cette pièce.
    expected = arm_path(scope,"Microsoft.ContainerService/managedClusters/aks-trg31-19d3b7b")
    need(presence["http"] == 200 and raw["tags"]["campaign"] == a.CAMPAIGN)
    a.eq(raw["id"],expected)
    a.eq(presence["target"]["id"],expected)
    props = raw["properties"]
    for k,v in obj(presence["state"]).items():
        need(k in props and same(props[k],v))
    p = fields(props, ("kubernetesVersion","provisioningState","disableLocalAccounts"))
    p["apiServerAccessProfile"] = fields(props["apiServerAccessProfile"],
                                       ("enablePrivateCluster","enablePrivateClusterPublicFQDN","disableRunCommand"))
    p["securityProfile"] = dict(workloadIdentity=fields(props["securityProfile"]["workloadIdentity"],("enabled",)))
    p["agentPoolProfiles"] = [fields(v, ("vmSize","count","maxPods","osSKU","enableNodePublicIP"))
                              for v in props["agentPoolProfiles"]]
    p["networkProfile"] = fields(props["networkProfile"],
                                ("networkPlugin","networkPluginMode","networkDataplane","networkPolicy",
                                 "podCidr","serviceCidr","dnsServiceIP"))
    return dict(id=expected, location=raw["location"], tags=fields(raw["tags"],("campaign",)),
                sku=fields(raw["sku"],("tier",)), properties=p)


def from_arm(lab, regional, identity, sources, other):
    """Renvoie (pièces, diagnostic). Tous les arguments sont des dictionnaires.

    Aucun accès à l'horloge, au disque ou au réseau. Une pièce manquante n'annule pas
    les autres lectures. Les seuls octets retournés sont les copies du plan épinglé.
    Les objets JSON doivent être écrits avec admit.pack sans retour à la ligne.
    """
    for arg in (lab,regional,identity,sources,other):
        obj(arg)
    files, states = {}, {}

    def add(key, operation):
        try:
            produced = operation()
            files[key] = clone(produced)
            states[key] = "OBSERVED"
        except Gap:
            states[key] = "MISSING"
        except (ValueError,TypeError,KeyError,AttributeError,IndexError,OverflowError):
            states[key] = "INCONSISTENT"

    def scope():
        return campaign_scope(at(files,"group.json"))

    def registry():
        acr = at(lab,"acr.json")
        a.eq(acr["id"],arm_path(scope(),"Microsoft.ContainerRegistry/registries/trg31img19d3b7b261229"))
        need(acr["tags"]["campaign"] == a.CAMPAIGN and type(acr["properties"]) is dict)
        return acr

    def presence():
        data = at(lab,"target-presence.json")
        if data != {"http":404}:
            need(data["http"] == 200)
            a.eq(data["target"]["id"],arm_path(scope(),"Microsoft.ContainerService/managedClusters/aks-trg31-19d3b7b"))
        return data

    add("group.json",lambda:group_from(lab,identity))
    add("append-role.json",lambda:authoritative_role(lab,other,scope()))
    add("identity.json",lambda:actor(identity,files))
    add("acr.json",registry)
    add("target-presence.json",presence)
    add("ownership.json",lambda:ownership(lab,regional,scope()))
    for name in ("target-history","versions","skus","quota","quota-compute","quota-network","network-overlap"):
        add(name+".json",lambda:at(regional,name+".json"))
    add("network.json",lambda:network(at(other,"network"),at(files,"network-overlap.json")))
    add("tfstate-evidence.json",lambda:tfstate(at(other,"tfstate")))
    for letter, name in (("a",a.A),("b",a.B)):
        def blob():
            proof, data = read_blob(at(other,"blobs"),name)
            files[letter+"-plan.jsonl"] = data
            return proof
        add(letter+"-blob.json",blob)
        states[letter+"-plan.jsonl"] = states[letter+"-blob.json"]
    if "a-blob.json" in files and "b-blob.json" in files:
        if files["a-blob.json"]["request_sha256"] == files["b-blob.json"]["request_sha256"]:
            for name in ("a-blob.json","b-blob.json","a-plan.jsonl","b-plan.jsonl"):
                files.pop(name)
                states[name] = "INCONSISTENT"
    add("accounts.json",lambda:account_bundle(lab,files,scope()))
    add("target.json",lambda:target(files,sources))
    if "cluster" in other or files.get("target-presence.json",{}).get("http")==200:
        add("cluster.json",lambda:cluster(at(other,"cluster"),at(files,"target-presence.json"),scope()))
    # Les observations ci-dessous sont partielles même si la lecture a bien abouti.
    gaps = set()
    for key in ("anonymousPullEnabled","adminUserEnabled","roleAssignmentMode"):
        if key not in files.get("acr.json",{}).get("properties",{}):
            gaps.add("registry."+key)
    patch = a.COMPUTE["kubernetes"]
    rows = files.get("versions.json",{}).get("values")
    if type(rows) is not list or not any(type(v) is dict and v.get("isPreview") is False
             and type(v.get("patchVersions")) is dict and patch in v["patchVersions"] for v in rows):
        gaps.add("versions.patch_non_preview")
    for record in files.get("accounts.json",{}).get("accounts",[]):
        area = record["containers"]
        label = "primary" if record["name"] == a.A else "secondary"
        for key in ("publicAccess","serverEncrypted","immutabilityDays","allowProtectedAppendWrites"):
            if key not in area.get("evidence",{}):
                gaps.add(label+".evidence."+key)
        if record["name"] == a.A:
            for key in ("publicAccess","authentication","effective_writers"):
                if key not in area.get("tfstate",{}):
                    gaps.add("primary.tfstate."+key)
    if "accounts.json" in files and any(s.startswith(("primary.","secondary.")) for s in gaps):
        states["accounts.json"] = "PARTIAL"
    if "identity.json" in files and "append_role_guid" in files["identity.json"] and "append-role.json" in files:
        if ActorGate(files["identity.json"]).ids()["append_role_id"].lower() != files["append-role.json"]["id"].lower():
            gaps.add("append_role.canonical_id_differs_from_admission")
    if "identity.json" in files and "append_role_guid" not in files["identity.json"]:
        states["identity.json"] = "PARTIAL"
    if "acr.json" in files and any(k.startswith("registry.") for k in gaps):
        states["acr.json"] = "PARTIAL"
    report = dict(schema="trg.aks.assembly/1", authorizes_aks=False, decision="NOT_EVALUATED",
                  pieces=states, gaps=sorted(gaps))
    return files,report
