"""Autorité de décision indépendante. Aucun appel réseau, aucune modification ARM."""
import argparse
import datetime as dt
import hashlib
import uuid as guidlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import runpy
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import clock

CAMPAIGN = "trg31aks-19d3b7b-261229"
REGION = "francecentral"
PLAN = "40dd935611fa2681ed580c73b4cc63f888edd3c7f2c0ef5afe3dc652e774ce52"
KYVERNO = "443323c4340bf173e8ce0d2ed1ed2fae09901dff54bcf499e645d6366032aceb"
A, B = "trg31apr19d3b7b261229","trg31bpr19d3b7b261229"
START = "2026-12-29T22:00:00Z"
END = "2027-01-05T22:00:00Z"
COMPUTE = dict(vm_size="Standard_D4as_v7",node_count=2,max_pods=110,kubernetes="1.35.10",
               os_sku="Ubuntu2404",tier="Free",os_disk_gib=64,snat_ips=1,
               node_resource_group="rg-"+CAMPAIGN+"-nodes")
NETWORK = dict(vnet="10.182.0.0/20",nodes="10.182.0.0/24",pods="10.184.0.0/16",
               services="10.186.0.0/22",dns="10.186.0.10")
NEXT = {
    "private_tfstate":"Contrôler le conteneur tfstate privé, la désactivation des clefs et le second plan.",
    "fresh_identity":"Relire l’identité Entra, le groupe, ses tags et le périmètre approuvé.",
    "address_space_reserved":"Confronter les plages réservées à l’inventaire complet du réseau.",
    "no_external_link":"Vérifier l’absence de peering, passerelle, délégation ou service exposé.",
    "no_name_collision":"Relire les objets de campagne et le groupe de nœuds avant toute modification.",
    "target_inventory":"Vérifier le module Terraform et les paramètres précis de la cible.",
    "version_available":"Relire les versions AKS disponibles dans la région.",
    "sku_available":"Vérifier la disponibilité régionale du SKU, ses capacités et ses restrictions.",
    "quota_approved":"Contrôler les marges CPU régionales et par famille, IP et répartiteur.",
    "acr_rbac_no_admin":"Vérifier le registre, son mode RBAC, les droits de lecture et les images.",
    "private_access_or_bootstrap":"Vérifier le chemin privé ou l’unique accès transitoire puis sa fermeture.",
    "rbac_review":"Auditer la portée des droits effectifs, y compris les héritages et les identités séparées.",
    "isolated_workloads":"Valider les politiques d’isolement, les refus et les empreintes des seules charges prévues.",
    "clock":"Mesurer la fenêtre complète sur la plateforme requise, conserver les refus.",
    "storage_and_restore":"Rejouer les épreuves de stockage et la restauration depuis B, puis le CSI pour la science.",
    "double_copy":"Relire les deux copies chiffrées et vérifier leur rétention et leurs empreintes.",
    "rollback":"Prouver l’arrêt externe réel après perte de progression et la capacité de retour sûr.",
    "cost_review":"Réconcilier coûts, temps consommé, réserve, devise et travail concret encore autorisé.",
    "watchdog":"Contrôler la garde indépendante armée, son identité, sa cible, le bail et la date limite.",
    "sealed_plan":"Relire les deux copies du plan gelé, le préfixe et les identifiants du travail demandé.",
}


def need(value):
    if not value:
        raise ValueError("unverified")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pack(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def pairs(items):
    result = dict(items)
    need(len(result) == len(items))
    return result


def decode(raw):
    obj = json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: need(False))
    need(type(obj) is dict)
    return obj


def digest(s):
    need(type(s) is str and re.fullmatch("[a-f0-9]{64}",s) and s != "0"*64)
    return s


def uuid(s):
    need(type(s) is str and re.fullmatch("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}",s)
         and s.strip("-0"))
    return s


def integer(n, minimum=0):
    need(type(n) is int and minimum <= n <= 10**17)
    return n


def utc(instant):
    return dt.datetime.fromtimestamp(instant,dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ts(s):
    need(isinstance(s,str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,9})?Z",s))
    return dt.datetime.fromisoformat(s[:-1]+"+00:00").timestamp()


def eq(left,right):
    need(type(left) is str and left.lower() == right.lower())


def name(value):
    need(type(value) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9._-]{0,88}",value))
    return value


class Missing(Exception):
    pass


class Inputs:
    """L'empreinte est fournie par le superviseur, séparément des pièces indexées."""
    def __init__(self, path, pin, phase, now):
        self.home = Path(path).resolve()
        self.pin, self.verified, self.files = pin, False, {}
        self.cache, self.used = {}, set()
        self.until = 0
        if pin:
            try:
                raw = self.load("index.json")
                need(sha(raw) == digest(pin))
                meta = decode(raw)
                need(meta["schema"] == "trg.aks.inputs/1" and meta["campaign"] == CAMPAIGN
                     and meta["phase"] == phase and meta["plan_sha256"] == PLAN and
                     re.fullmatch("[a-f0-9]{32}",meta["nonce"]))
                observed = ts(meta["as_of"])
                self.until = min(int(ts(meta["expires_at"])),int(observed)+900)
                need(ts(START) <= observed <= now < self.until <= ts(END))
                need(0 < len(meta["files"]) <= 100)
                self.files = {name(k):digest(v) for k,v in meta["files"].items()}
                need("index.json" not in self.files)
                self.nonce = meta["nonce"]
                self.verified = True
            except Exception:
                self.files = {}

    def load(self, filename):
        file = self.home/name(filename)
        if not file.is_file():
            raise Missing(filename)
        need(file.resolve(strict=True) == file and 0 < file.stat().st_size <= 16*1024*1024)
        return file.read_bytes()

    def raw(self, filename):
        if filename not in self.cache:
            if self.pin and filename not in self.files:
                raise Missing(filename)
            blob = self.load(filename)
            if self.pin:
                need(self.files[filename] == sha(blob))
            self.cache[filename] = blob
        self.used.add(filename)
        return self.cache[filename]

    def get(self, filename):
        return decode(self.raw(filename))


def stop_test(record, target, now):
    need(record["target"] == target and record["scope"] == "dedicated" and
         record["reason"] == "LOST_PROGRESS" and record["state"] == "Stopped" and
         record["verified"] is True)
    last, request, confirmed = [ts(record[k]) for k in ("last_progress_utc","stop_utc","confirmed_utc")]
    need(ts(START) <= last < request <= confirmed <= now < ts(END))
    need(900 <= request-last <= 1200 and confirmed-request <= 300)
    return dict(cible=target,attente_s=round(request-last,3),arret_s=round(confirmed-request,3))


def initial_storage(r):
    summary = r.get("preflight.json")
    s = summary["synthetic"]
    need(s["schema"] == "trg.aks.probe/1" and s["scope"] == "synthetic_only" and s["identity"] == "aci"
         and s["passed"] is True and s["restoration_only_from_b"] is True and s["same_feed_twice"] is True
         and s["sse_headers_verified"] is True and s["tls_min"] == "1.2")
    need(set(s["checks"]) == {"state_compare_and_set","duplicate","injected_offline","injected_lost_ack",
                             "injected_read_corruption","reopen_and_complete","if_none_match","double_read","restore_b"})
    need(len(s["stats"]) == 3 and all(integer(v["reads"],1) and integer(v["writes"],1)
                                      and v["errors"] == 0 for v in s["stats"]))
    need(s["stream"]["count"] == 3 and s["stream"]["bytes"] == 196617 and
         digest(s["manifest_sha256"]) == "222b3af25baa332c1e4a57a4c842a1965766a8a9c34b6794bd1ed8695ea7665a"
         and digest(s["stream"]["sha256"]) == "70fd1940bac95e1fd3e12fd4a8c4a843d6f74830bd10e07209c2e09962056bc6")
    need(summary["first"]["checks"]["storage"]["exit"] == 0 and
         summary["second"]["artifacts"]["plan.jsonl"] == PLAN)
    return {"scope":"synthetic_only","segments":s["stream"]["count"]}


def prior_tests(r):
    jobs = r.get("azure-jobs.json")
    pre = r.get("preflight.json")
    ver = r.get("verification.json")
    need(jobs["scope"] == "azure-software-only" and
         jobs["tf"]["foundation"] == {"first":{"imports":19,"mutations":0},"second":{"imports":0,"mutations":0}})
    for k in ("plan_render","plan_tests","test_live","test_seal"):
        need(pre["second"]["checks"][k]["exit"] == 0 and digest(pre["second"]["checks"][k]["sha256"]))
    for k in ("nodecheck","deployment","oci"):
        need(ver["readback"]["stages"][k]["exit"] == 0 and digest(ver["readback"]["stages"][k]["sha256"]))
    need(ver["kyverno"]["scope"] == "software" and ver["kyverno"]["passed"] is True and
         ver["kyverno"]["steps"]["ky-plan"] == [0,KYVERNO])
    return {"phase":"software","collecte":False}


def duration_cost(m, planned, now, valid_until, stop_at, review):
    # Tous les montants en microdollars, jamais de conversion implicite depuis des dépenses inconnues.
    need(m["schema"]=="trg.aks.budget/1" and m["authorizes_aks"] is True)
    need(m["currency"] == "USD" and m["campaign"] == CAMPAIGN and
         0 <= now-ts(m["observed_utc"]) <= 900 and ts(START) <= now < ts(END))
    need(m["window_start"] == START and integer(m["scheduled_seconds"],1) == planned)
    need(digest(m["ledger_sha256"]) and digest(m["tariff_sha256"]))
    used = sum(integer(s,1) for s in m["compute_seconds"])
    reserve = integer(m["teardown_seconds"],1)
    need(0 < used and used+planned+reserve <= 72*3600)
    need(valid_until + planned + reserve <= stop_at <= ts(END))
    meters = m["meters"]
    need(set(meters) >= {"compute","disks","network","storage","registry","watchdog"})
    costs = [sum(integer(row[k]) for row in meters.values()) for k in
             ("spent_microusd","next_microusd","reserve_microusd")]
    spent, scheduled, teardown = costs
    need(spent > 0 and scheduled > 0 and teardown > 0 and meters["compute"]["next_microusd"] > 0)
    need(spent >= integer(m["posted_microusd"]) and spent+scheduled+teardown <= 75000000)
    rate = integer(m["eur_per_usd_ppm"],1)
    need(digest(m["fx_sha256"]))
    euros = ((spent+scheduled+teardown)*rate+999999)//1000000
    reviewed = euros > 30000000
    if reviewed:
        vote = review()
        need(vote["campaign"] == CAMPAIGN and vote["decision"] == "APPROVED" and
             vote["forecast_microeur"] == euros and ts(m["observed_utc"]) <= ts(vote["at"]) <= now
             and digest(vote["quote_sha256"]) == sha(pack(m)))
    return dict(spent_usd=spent/1000000,scheduled_usd=scheduled/1000000,teardown_usd=teardown/1000000,
                forecast_total_eur=euros/1000000,review_30_eur=reviewed,used_seconds=used,
                scheduled_seconds=planned,teardown_seconds=reserve)

class Gate:
    def __init__(self, source, phase, now):
        self.r, self.phase, self.now = source, phase, now
        self.science = phase == "science"
        self.valid = min(now+300, source.until) if source.verified else now+300

    def actor(self):
        item = self.r.get("identity.json")
        need(item["campaign"] == CAMPAIGN and item["environmentName"] == "AzureCloud" and
             item["state"] == "Enabled" and item["name"] == "FHIR" and item["phase"] == self.phase and
             item["mode"] in (("admit-batch",) if self.science else ("create","close-bootstrap","qualify")))
        for key in ("subscription_id","tenant_id","actor_id"):
            uuid(item[key])
        return item

    def ids(self):
        a = self.actor()
        root = "/subscriptions/"+a["subscription_id"]+"/resourceGroups/rg-"+CAMPAIGN
        provider = root+"/providers/"
        guid=str(guidlib.UUID(bytes_le=hashlib.sha256((root+"/append-verify").encode()).digest()[:16]))
        need(uuid(a["append_role_guid"])==guid)
        return dict(actor_id=a["actor_id"],tenant_id=a["tenant_id"],group_id=root,
                    cluster_id=provider+"Microsoft.ContainerService/managedClusters/aks-trg31-19d3b7b",
                    network_id=provider+"Microsoft.Network/virtualNetworks/vnet-"+CAMPAIGN,
                    collector_id=provider+"Microsoft.ManagedIdentity/userAssignedIdentities/trg-collector",
                    registry_id=provider+"Microsoft.ContainerRegistry/registries/trg31img19d3b7b261229",
                    append_role_id="/subscriptions/"+a["subscription_id"]+"/providers/Microsoft.Authorization/roleDefinitions/"+guid)

    def creating(self):
        return self.actor()["mode"] == "create"

    def accounts(self):
        entries = self.r.get("accounts.json")["accounts"]
        need(len(entries)==2 and {s["name"] for s in entries} == {A,B})
        for item in entries:
            eq(item["id"],self.ids()["group_id"]+"/providers/Microsoft.Storage/storageAccounts/"+item["name"])
            need(item["location"] == REGION and item["kind"] == "StorageV2")
            p = item["properties"]
            need(p["allowSharedKeyAccess"] is False and p["allowBlobPublicAccess"] is False and
                 p["minimumTlsVersion"] == "TLS1_2" and p["supportsHttpsTrafficOnly"] is True)
        return {s["name"]:s["containers"] for s in entries}

    def private_tfstate(self):
        containers = self.accounts()[A]
        need(containers["tfstate"]["publicAccess"] == "None" and
             containers["tfstate"]["authentication"] == "Entra" and
             set(containers["tfstate"]["effective_writers"]) == {self.actor()["actor_id"]})
        prior_tests(self.r)

    def fresh_identity(self):
        ids = self.ids()
        group = self.r.get("group.json")
        eq(group["id"],ids["group_id"])
        need(group["location"] == REGION and group["properties"]["provisioningState"] == "Succeeded")
        expected = dict(owner="trg31-research",campaign=CAMPAIGN,purpose="isolated-lab",limitEUR="30",
                        evidenceDays="30",expiry=END)
        need(all(group["tags"][k] == v for k,v in expected.items()))
        need(ts(START) <= self.now < ts(END))

    def address_space_reserved(self):
        record = self.r.get("network.json")
        need(record["campaign"] == CAMPAIGN and record["reserved"] == NETWORK and record["nextLink"] is None)
        ranges = [ipaddress.ip_network(NETWORK[s]) for s in ("vnet","pods","services")]
        if "comparison_sha256" in record:
            need(self.creating() and "networks" not in record and
                 digest(record["comparison_sha256"]) == sha(self.r.raw("network-overlap.json")))
            cmp=self.r.get("network-overlap.json")
            names=("vnet","pods","services")
            need(cmp["campaign"]==CAMPAIGN and cmp["requested"]=={k:NETWORK[k] for k in names}
                 and cmp["nextLink"] is None and cmp["own_network_present"] is False and
                 integer(cmp["examined_prefixes"]) >= integer(cmp["examined_networks"])
                 and set(cmp["conflicts"])==set(names)
                 and all(integer(cmp["conflicts"][k])==0 for k in names))
            return
        for existing in record["networks"]:
            if not self.creating() and existing["id"].lower() == self.ids()["network_id"].lower():
                need(existing["prefixes"] == [NETWORK["vnet"]])
                continue
            need(existing["prefixes"] and all(not ipaddress.ip_network(net).overlaps(target)
                 for net in existing["prefixes"] for target in ranges))

    def no_external_link(self):
        record = self.r.get("network.json")
        need(record["peerings"] == [] and record["foreign_routes"] == [] and record["gateways"] == []
             and record["foreign_links"] == [] and record["exposed_services"] == [])
        if not self.creating():
            n = self.r.get("vnet.json")
            eq(n["id"], self.ids()["network_id"])
            need(n["tags"]["campaign"] == CAMPAIGN and n["properties"]["virtualNetworkPeerings"] == []
                 and n["properties"]["addressSpace"]["addressPrefixes"] == [NETWORK["vnet"]])

    def no_name_collision(self):
        objects = self.r.get("ownership.json")
        need(objects["nextLink"] is None and objects["campaign"] == CAMPAIGN)
        expected = self.ids()
        reserved = [expected[k].lower() for k in ("cluster_id","network_id","collector_id")]
        reserved += [(expected["group_id"]+"/providers/"+p).lower() for p in
                     ("Microsoft.Network/networkSecurityGroups/nsg-"+CAMPAIGN,
                      "Microsoft.ManagedIdentity/userAssignedIdentities/trg31-aks-control")]
        actual = [v["id"].lower() for v in objects["resources"]]
        need(len(actual) == len(set(actual)) and expected["registry_id"].lower() in actual)
        if self.creating():
            need(objects["nodes_group_http"] == 404 and not set(reserved).intersection(actual))
            need(self.r.get("target-presence.json")=={"http":404})
            prior=self.r.get("target-history.json")
            need(prior["target_sha256"]==sha(expected["cluster_id"].lower().encode()) and
                 prior["start"]==START and 0 <= self.now-ts(prior["until"]) <= 900 and
                 type(prior["events"]) is list)
            # Une trace d’écriture, suppression ou action antérieure exige une revue distincte.
            for event in prior["events"]:
                need(event["action"].lower().endswith("/read") and
                     digest(event["event_sha256"]) and ts(START)<=ts(event["utc"])<=ts(prior["until"]))
        else:
            need(objects["nodes_group_http"] == 200 and set(reserved) <= set(actual))
            for obj in objects["resources"]:
                if obj["id"].lower() in reserved:
                    need(obj["tags"]["campaign"] == CAMPAIGN and obj["location"] == REGION)
            eq(objects["nodes_managed_by"], expected["cluster_id"])

    def target_inventory(self):
        target = self.r.get("target.json")
        need(target["compute"] == COMPUTE and target["network"] == NETWORK and target["location"] == REGION
             and target["campaign"] == CAMPAIGN and target["plan_sha256"] == PLAN)
        for k,v in self.ids().items():
            eq(target[k],v)
        for file in ("versions.tf","identity.tf","admission.tf","cluster.tf"):
            need(digest(target["modules"][file]) == sha((HERE.parent/"terraform"/"cluster"/file).read_bytes()))
        if not self.creating():
            live = self.r.get("cluster.json")
            eq(live["id"],self.ids()["cluster_id"])
            p=live["properties"]
            need(live["tags"]["campaign"] == CAMPAIGN and p["kubernetesVersion"] == COMPUTE["kubernetes"]
                 and p["provisioningState"] == "Succeeded" and live["sku"]["tier"] == "Free"
                 and p["apiServerAccessProfile"]["enablePrivateCluster"] is True
                 and p["apiServerAccessProfile"]["enablePrivateClusterPublicFQDN"] is False
                 and p["disableLocalAccounts"] is True and p["securityProfile"]["workloadIdentity"]["enabled"] is True)
            pools = p["agentPoolProfiles"]
            need(len(pools) == 1 and pools[0]["vmSize"] == COMPUTE["vm_size"] and pools[0]["count"] == 2
                 and pools[0]["maxPods"] == 110 and pools[0]["osSKU"] == "Ubuntu2404"
                 and pools[0]["enableNodePublicIP"] is False)
            net = p["networkProfile"]
            need(net["networkPlugin"] == "azure" and net["networkPluginMode"] == "overlay"
                 and net["networkDataplane"] == "cilium" and net["networkPolicy"] == "cilium"
                 and net["podCidr"] == NETWORK["pods"] and net["serviceCidr"] == NETWORK["services"])

    def version_available(self):
        versions=self.r.get("versions.json")
        need(versions["location"] == REGION and len(versions["values"]) == 1)
        v=versions["values"][0]
        key=COMPUTE["kubernetes"]
        need(isinstance(v["patchVersions"],dict) and key in v["patchVersions"]
             and v.get("version","1.35")=="1.35")
        if "isPreview" in v:
            need(v["isPreview"] is False)
            return
        # The provider omits this property entirely for some stable minors.
        # Require the release calendar AND two separate regional reads.
        cross = self.r.get("release.json")
        need(key=="1.35.10" and v["version"]=="1.35" and
             cross["minor"]=="1.35" and cross["patch"]==key and cross["region"]==REGION and
             cross["official"]=="https://learn.microsoft.com/en-us/azure/aks/supported-kubernetes-versions"
             and cross["ga"]=="2026-03" and cross["eol"]=="2027-03" and
             ts("2026-04-01T00:00:00Z")<=self.now<ts("2027-03-01T00:00:00Z") and
             0<=self.now-ts(cross["as_of"])<900 and "KubernetesOfficial" in v["capabilities"]["supportPlan"])
        patch=v["patchVersions"][key]
        need(type(patch) is dict and patch.get("isPreview",False) is False)
        for channel in ("cli","rest_alt"):
            data=cross[channel]
            # Azure CLI serializes an omitted REST property as null. It only
            # corroborates the exact patch set and cannot override REST.
            flag=data.get("isPreview",False)
            need((flag is False or (channel=="cli" and flag is None)) and data["version"]=="1.35" and
                 "KubernetesOfficial" in data["capabilities"]["supportPlan"] and
                 data["patchVersions"]==v["patchVersions"])
        need(cross["rest_alt_version"]=="2026-03-01")

    def sku_available(self):
        response=self.r.get("skus.json")
        need(response["nextLink"] is None)
        candidates=[item for item in response["value"] if item["resourceType"] == "virtualMachines"
                    and item["name"] == COMPUTE["vm_size"] and type(item["locations"]) is list
                    and any(loc.isascii() and loc.lower() == REGION for loc in item["locations"])]
        need(len(candidates)==1 and candidates[0]["restrictions"] == [])
        sku=candidates[0]
        caps={item["name"]:item["value"] for item in sku["capabilities"]}
        need(int(caps["vCPUs"])==4 and float(caps["MemoryGB"])==16 and "V2" in caps["HyperVGenerations"])
        return name(sku["family"])

    def quota_approved(self):
        q = self.r.get("quota.json")
        need(q["location"] == REGION and q["nextLink"] is None)
        values={r["name"]["value"].lower():integer(r["limit"])-integer(r["currentValue"]) for r in q["value"]}
        need(len(values) == len(q["value"]))
        creating = self.creating()
        for meter, minimum in ((self.sku_available(),8),("cores",8),("PublicIPAddresses",1),("LoadBalancers",1)):
            need(values[meter.lower()] >= (minimum if creating else 0))

    def acr_rbac_no_admin(self):
        acr=self.r.get("acr.json")
        eq(acr["id"],self.ids()["registry_id"])
        p=acr["properties"]
        need(acr["tags"]["campaign"]==CAMPAIGN and acr["location"] == REGION and p["adminUserEnabled"] is False
             and p["anonymousPullEnabled"] is False and p["roleAssignmentMode"] == "LegacyRegistryPermissions"
             and p["provisioningState"] == "Succeeded")

    def private_access_or_bootstrap(self):
        access=self.r.get("access.json")
        eq(access["cluster_id"], self.ids()["cluster_id"])
        if access["enabled"] is True:
            need(self.creating() and access["temporary_only"] is True and access["direct_route"] is False)
            who=uuid(access["principal_id"])
            need(access["effective_invokers"] == [who] and access["principal_type"] == "ServicePrincipal")
            required=runpy.run_path(str(HERE.parent/"qualification"/"permissions.py"))["required"]()
            need(set(access["allowed_actions"]) == set(required["actions"]) and
                 set(access["allowed_data_actions"]) == set(required["read"]+required["additional"]) and
                 access["wildcards"] == [] and access["foreign_assignments"] == [])
            return dict(enabled=True, principal_id=who, temporary_only=True)
        need(access["enabled"] is False)
        if self.actor()["mode"] == "close-bootstrap":
            need(access["closure_required"] is True and not self.science and
                 access["effective_invokers"] == [uuid(access["principal_id"])] and
                 access["revocations"] == access["effective_invokers"])
        else:
            need(access["effective_invokers"] == [])
            if self.creating():
                need(access["direct_route"] is True and digest(access["private_path_sha256"]))
            else:
                need(self.r.get("cluster.json")["properties"]["apiServerAccessProfile"]["disableRunCommand"] is True)
        return dict(enabled=False)

    def rbac_review(self):
        report=self.r.get("permissions.json")
        ids=self.ids()
        eq(report["group_id"],ids["group_id"])
        eq(report["append_role_id"],ids["append_role_id"])
        need(set(report["data_actions"]) == {"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/"+a
                                          for a in ("read","write")} and report["actions"] == []
             and report["unexpected_grants"] == [] and report["unevaluated_assignments"] == []
             and report["inherited_conflicts"] == [] and report["tfstate_workload_access"] == [])
        actors = [uuid(report[k]) for k in ("guard","test","terraform")]
        need(actors[-1] == ids["actor_id"] and len(set(actors)) == len(actors))
        if not self.creating():
            need(uuid(report["collector"]) not in actors and report["collector_subjects"] ==
                 ["system:serviceaccount:trg-aks-system:trg-collector"])
            if self.actor()["mode"] != "close-bootstrap":
                self.qualification()

    def qualification(self):
        result=self.r.get("qualification.json")
        need(result["schema"]=="trg.aks.qualification/1" and result["mode"] in ("inventory","qualify") and
             result["passed"] is True and result["external_stop_required"] is True
             and result["cluster_sha256"]==sha(self.ids()["cluster_id"].lower().encode()))
        original={k:v for k,v in result.items() if k != "result_sha256"}
        need(digest(result["inventory_sha256"]) and digest(result["result_sha256"])==sha(pack(original)))
        need(self.r.raw("qualification.json")==self.r.raw("qualification-b.json"))
        need(result["audit"] and all(e["complete"] is True and e["result_utc_ns"]>=e["submitted_utc_ns"]
                                     and digest(e["output_sha256"]) for e in result["audit"]))
        need(ts(START)*10**9 <= result["started_utc_ns"] < result["end_utc_ns"] <= (self.now+1)*10**9)
        need(all(result["admission"][k] is True for k in
                 ("two_ready","private_aks","foreign_free","disk_csi","read_ok","least_privilege")))
        if result["mode"] == "qualify":
            need(result["admission"]["bootstrap_ok"] is True)
        return result

    def isolated_workloads(self):
        prior_tests(self.r)
        actual=self.r.get("isolation.json")
        need(actual["campaign"] == CAMPAIGN and actual["public_services"] == [] and
             actual["undeclared_destinations"] == [] and actual["unexpected_secrets"] == [] and
             actual["mutable_images"] == [] and actual["unapproved_privileges"] == [] and
             digest(actual["manifest_sha256"]) == sha(self.r.raw("workload.json")))
        if self.science:
            need(actual["scope"] == "observed" and
                 all(actual["observations"][k] == "DENIED" for k in ("internet","metadata","foreign_namespace"))
                 and actual["observations"]["witness"] == "ALLOWED" and actual["gitops"] == "FROZEN")
        else:
            need(actual["scope"] == "qualification_only" and actual["scientific_workloads"] == [])


    def clock(self):
        if not self.science:
            item=self.r.get("clock.json")
            result=clock.verify(item)
            need(0 <= self.now+1-item["samples"][-1][2]/10**9 <= 900)
            return result
        cfg=self.r.get("inventory.json")
        sys.path.insert(0,str(HERE.parent/"nodecheck"))
        import bounds
        need(cfg["plan_sha256"] == PLAN and cfg["batch"] == self.r.get("work.json")["batch"]
             and cfg["cluster_id_sha256"] == sha(self.ids()["cluster_id"].lower().encode()))
        a,b = (self.r.raw(k+"-nodecheck.json") for k in ("a","b"))
        need(a == b and self.r.get("nodecheck-manifest.json")["stream"]["sha256"] == sha(a))
        item=decode(a)
        need(item["inventory_sha256"] == sha(pack(cfg)) and item["schema"]=="trg.aks.nodecheck-trace/1")
        need(cfg["opens_ns"] <= item["evaluated_ns"] <= (self.now+1)*10**9 < cfg["expires_ns"])
        need(self.valid <= cfg["expires_ns"]//10**9 and self.qualification()["system_uid_sha256"] ==
             cfg["kube_system_uid_sha256"])
        result=bounds.replay(cfg,{k:v["body"] for k,v in item["saved"].items()})
        need(result["status"]=="QUALIFIED" and pack(result)==pack(item["verdict"]))
        receipt=self.r.get("nodecheck-job.json")
        need(receipt["authenticated_reports"]==2 and receipt["exit"]==0 and
             receipt["manifest_sha256"]==sha(self.r.raw("nodecheck-manifest.json")) and
             receipt["session"]==cfg["session"])

    def storage_and_restore(self):
        initial_storage(self.r)
        if self.science:
            report=self.qualification()
            need(report["mode"]=="qualify" and report["admission"]["least_privilege"] is True)
            raw=report["csi_raw"]
            need(sha(pack(raw))==digest(report["receipt_sha256"]) and
                 report["bindings_removed"] is True and report["terminal"] is True)
            reviewed=runpy.run_path(str(HERE.parent/"bufferimage"/"receipt.py"))["verify"](raw)
            need(pack(reviewed)==pack(report["csi"]) and reviewed["physical_resize"] is True)
            previous=self.r.raw("inventory-receipt.json")
            need(previous==self.r.raw("inventory-receipt-b.json") and sha(previous)==report["inventory_receipt_sha256"])
            observed=decode(previous)
            check=digest(observed.pop("result_sha256"))
            need(check==sha(pack(observed)) and observed["passed"] is True and observed["mode"]=="inventory"
                 and observed["end_utc_ns"]<=report["started_utc_ns"] and
                 all(report[k]==observed[k] for k in ("cluster_sha256","cluster_uid_sha256","inventory_sha256",
                                                       "system_uid_sha256")))
            restore=self.r.get("csi-restore.json")
            need(restore["pvc_uid_sha256"]==digest(raw["after"]["pvc_uid_sha256"]) and
                 restore["restored_from"]=="B" and restore["sha256"]==digest(restore["source_sha256"])
                 and restore["interruptions"]==0 and restore["disk_key_sha256"]==reviewed["disk_key_sha256"]
                 and restore["arm_encryption"].startswith("EncryptionAtRestWith"))

    def double_copy(self):
        containers=self.accounts()
        for account in (A,B):
            area=containers[account]["evidence"]
            need(area["publicAccess"]=="None" and area["immutabilityDays"]>=30 and
                 area["serverEncrypted"] is True and area["allowProtectedAppendWrites"] is False)
        copies=[self.r.raw(k+"-plan.jsonl") for k in ("a","b")]
        need(copies[0]==copies[1] and sha(copies[0])==PLAN)

    def rollback(self):
        stop_test(self.r.get("stop-test.json"), "ACI", self.now)
        if self.science:
            stop_test(self.r.get("stop-aks.json"),"AKS", self.now)
        role=self.r.get("stop-rights.json")
        eq(role["scope"],self.ids()["cluster_id"])
        need(role["principal"]==uuid(self.r.get("permissions.json")["guard"]) and
             set(x.lower() for x in role["actions"])=={"microsoft.containerservice/managedclusters/read",
                                                     "microsoft.containerservice/managedclusters/stop/action"}
             and role["data_actions"]==[] and role["inherited_conflicts"]==[])
        need(role["lease_access"]=="read" and role["independent_authority"] is True)

    def schedule(self):
        job=self.r.get("work.json")
        payload=self.r.get("workload.json")
        need(payload and payload["campaign"]==CAMPAIGN and payload["ids"] == job["ids"] and
             payload["phase"]==self.phase and digest(payload["executable_sha256"]))
        need(job["phase"]==self.phase and job["mode"]==self.actor()["mode"] and job["campaign"]==CAMPAIGN
             and job["plan_sha256"]==PLAN and integer(job["batch"],1) <= 352 and
             digest(job["workload_sha256"])==sha(self.r.raw("workload.json")) and
             job["concurrency"]==1 and job["status"]=="READY" and job["in_flight"]==0)
        tasks=job["ids"]
        need(type(tasks) is list and 1 <= len(tasks) <= 3 and len(set(tasks)) == len(tasks))
        if self.science:
            full=[decode(x) for x in self.r.raw("a-plan.jsonl").splitlines()]
            lease=self.r.get("lease.json")
            offset=integer(lease["progress"])
            need(offset < len(full) and full[offset]["tranche"] == job["batch"] and
                 [r["id"] for r in full[offset:] if r["tranche"]==job["batch"]]==tasks)
            prerequisites=self.r.get("lane.json")
            need(prerequisites["plan_sha256"]==PLAN and prerequisites["ids"]==tasks and
                 prerequisites["cluster_sha256"]==sha(self.ids()["cluster_id"].lower().encode())
                 and prerequisites["head"]==digest(lease["head"]) and
                 prerequisites["missing"]==[] and prerequisites["incomplete"]==[])
            records=prerequisites["replays"]
            need(len(records)>0 and all(r["status"]=="VERIFIED" and digest(r["proof_sha256"]) for r in records))
        elif job["mode"]=="close-bootstrap":
            need(tasks==["close-bootstrap"])
        else:
            need(set(tasks) <= {"nodecheck","inventory","csi","stop-drill","binding","access-test"})
        return integer(job["scheduled_seconds"],1)

    def sealed_plan(self):
        data=self.r.raw("a-plan.jsonl")
        need(sha(data)==PLAN and data == self.r.raw("b-plan.jsonl"))
        rows=[decode(x) for x in data.splitlines()]
        need(len(rows)==898 and len({r["id"] for r in rows})==898 and
             rows[-1]["tranche"]==352 and all(t["ordre"]==i and t["statut_initial"]=="NOT_RUN"
                                             for i,t in enumerate(rows,1)))
        self.schedule()

    def cost_review(self):
        budget=self.r.get("budget.json")
        for tag in ("ledger","tariff","fx"):
            need(digest(budget[tag+"_sha256"])==sha(self.r.raw(tag+".json")))
        history=self.r.get("ledger.json")
        need(history["campaign"]==CAMPAIGN and history["compute_seconds"]==budget["compute_seconds"]
             and history["posted_microusd"]==budget["posted_microusd"]
             and history["unpriced"]==[] and history["unaccounted_compute"]==[])
        need(self.r.get("fx.json")["eur_per_usd_ppm"]==budget["eur_per_usd_ppm"] and
             self.r.get("tariff.json")["meters"]==budget["meters"])
        return duration_cost(budget,self.schedule(),self.now,self.valid,self.deadline(),
                             lambda:self.r.get("review30.json"))

    def deadline(self):
        lease=self.r.get("lease.json")
        guard=self.r.get("workflow.json")["properties"]["parameters"]
        stop=ts(lease["utcLimit"])
        need(self.now < stop <= ts(guard["deadline"]["value"]) <= ts(END))
        return int(stop)

    def watchdog(self):
        item=self.r.get("workflow.json")
        ids=self.ids()
        eq(item["id"],ids["group_id"]+"/providers/Microsoft.Logic/workflows/trg31-safe-stop")
        guard_id=ids["group_id"]+"/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop"
        bound=item["identity"]["userAssignedIdentities"]
        need(len(bound)==1)
        guard, account=next(iter(bound.items()))
        eq(guard,guard_id)
        eq(account["principalId"],self.r.get("permissions.json")["guard"])
        p=item["properties"]
        need(item["location"]==REGION and item["tags"]["campaign"]==CAMPAIGN and
             p["state"]=="Enabled" and p["provisioningState"]=="Succeeded")
        params=p["parameters"]
        eq(params["aks"]["value"],ids["cluster_id"])
        need(params["campaign"]["value"]==CAMPAIGN and params["watchdog"]["value"]==
             "https://"+A+".blob.core.windows.net/state/watchdog.json")
        expected=decode((HERE.parent/"terraform"/"safety"/"watchdog.json").read_bytes())
        def walk(v):
            if isinstance(v,list):
                for i in v:
                    walk(i)
            elif isinstance(v,dict):
                if v.get("type")=="ManagedServiceIdentity":
                    eq(v.pop("identity"),guard_id)
                for k in v.values():
                    walk(k)
        actual=p["definition"]
        walk(actual)
        need(pack(actual)==pack(expected))
        state=self.r.get("lease.json")
        need(state["schema"]=="trg.aks.watchdog/1" and state["campaign"]==CAMPAIGN and
             state["plan"]==PLAN and state["total"]==898 and state["phase"]=="idle" and
             state["stop"] is False and state["active"] is None and state["owner"] is None and
             0 <= self.now-ts(state["progressUTC"]) < 900 and ts(state["leaseUTC"]) > self.valid+20
             and ts(state["leaseUTC"])<=self.deadline() and integer(state["progress"])<898)
        digest(state["head"])
        head=self.r.raw("head.json")
        need(head==self.r.raw("head-b.json") and sha(head)==state["head"] and
             pack(dict(decode(head)["after"],head=state["head"]))==pack(state))

    def receipt(self):
        need(self.r.verified and self.valid>self.now and self.now>=ts(START) and self.now<ts(END))
        controls={}
        for key in NEXT:
            answer=getattr(self,key)()
            need(answer is not False)
            controls[key]=True
        item=dict(schema="trg.aks.admission/1", decision="ADMIT", campaign=CAMPAIGN, plan_sha256=PLAN,
                  phase=self.phase, scientific=self.science, nonce=self.r.nonce,
                  started_at=START, issued_at=utc(self.now), valid_until=utc(self.valid),
                  stop_at=utc(self.deadline()), input_sha256=self.r.pin,
                  compute=COMPUTE, network=NETWORK, bootstrap=self.private_access_or_bootstrap(),
                  budget=self.cost_review(), controls=controls, **self.ids())
        return item


def evaluate(src, phase, now):
    gate=Gate(src,phase,now)
    checks=[]
    for k,next_action in NEXT.items():
        try:
            getattr(gate,k)()
            status, missing=("VERIFIED" if src.verified else "UNANCHORED"),""
        except Missing as error:
            status, missing="MISSING",str(error)
        except Exception:
            status, missing="REJECTED",""
        checks.append(dict(control=k,status=status,first_missing=missing,
                           next_action=next_action if status!="VERIFIED" else ""))
    facts={}
    for key, function in (("aci_stop",lambda:stop_test(src.get("stop-test.json"),"ACI",now)),
                          ("software",lambda:prior_tests(src)),
                          ("clock_aci",lambda:clock.verify(src.get("clock.json"))),
                          ("storage_aci",lambda:initial_storage(src))):
        try:
            facts[key]=function()
        except Exception:
            facts[key]=None
    admitted=None
    if src.verified and all(r["status"]=="VERIFIED" for r in checks):
        try:
            admitted=gate.receipt()
        except Exception:
            admitted=None
    report=dict(schema="trg.aks.assessment/1",phase=phase,at=utc(now),index_verified=src.verified,
                outcome="ADMIT" if admitted else "REFUSE",compute_allowed=admitted is not None,
                scientific_allowed=admitted is not None and gate.science,
                controls=checks,partial_checks=facts)
    return report, admitted


def write(root, filename, data):
    blob=pack(data)
    with (root/filename).open("xb") as file:
        file.write(blob)
        file.flush()
        os.fsync(file.fileno())
    return sha(blob)


def cli():
    p=argparse.ArgumentParser(description="Décision AKS indépendante sur pièces Azure")
    p.add_argument("--phase",choices=["initial","science"],required=True)
    p.add_argument("--diagnostic",action="store_true",help="Revue non autorisante de pièces incomplètes")
    p.add_argument("inputs",type=Path)
    p.add_argument("pin",nargs="?")
    p.add_argument("dest",type=Path)
    a=p.parse_args()
    need(os.name=="posix" and a.diagnostic==(a.pin is None) and
         not a.dest.resolve().is_relative_to(a.inputs.resolve()))
    if not a.diagnostic:
        need(os.environ.get("TRG_ADMIT_IN_AZURE")=="1")
    now=int(time.time())
    source=Inputs(a.inputs,a.pin,a.phase,now)
    status, item=evaluate(source,a.phase,now)
    if a.diagnostic:
        need(item is None)
    if item is not None:
        need(now <= time.time() < ts(item["valid_until"]))
    os.umask(0o077)
    a.dest.mkdir(mode=0o700,exist_ok=False)
    if item:
        status["admission_sha256"]=write(a.dest,"admission.json",item)
    pin=write(a.dest,"decision.json",status)
    print("CONTROL_DECISION",status["outcome"],a.phase,pin,flush=True)
    for result in status["controls"]:
        print("CONTROL_CHECK",result["control"],result["status"],result["first_missing"],flush=True)
    if item:
        print("CONTROL_ADMISSION",status["admission_sha256"],flush=True)
    return 0 if item else 3


if __name__=="__main__":
    try:
        sys.exit(cli())
    except Exception:
        sys.exit("CONTROL_ABORT")

