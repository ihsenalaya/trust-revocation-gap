#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline review of a private path. Reads normalized control-plane exports only."""
import json
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe as p

need = p.need
CAMPAIGN = "trg31aks-19d3b7b-261229"
GROUP = "rg-"+CAMPAIGN
REGION = "francecentral"
PLAN = "40dd935611fa2681ed580c73b4cc63f888edd3c7f2c0ef5afe3dc652e774ce52"
REGISTRY = "trg31img19d3b7b261229"
DELEGATE = "Microsoft.ContainerInstance/containerGroups"
PROBE = "10.182.1.0/28"
ROLE = "Microsoft.ContainerService/managedClusters/namespaces/read"
TTL = "2027-01-05T22:00:00Z"


def pack(item):
    return json.dumps(item, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()


def pin(item):
    return p.sha(pack(item))


def ident(item, path):
    need(item["id"].lower() == path.lower())


def tagged(item, path):
    ident(item, path)
    t = item["tags"]
    need(item["location"] == REGION and t["campaign"] == CAMPAIGN and t["owner"] == "trg31-research"
         and t["purpose"] == "isolated-lab" and t["expiry"] == TTL and t["limitEUR"] == "30"
         and t["evidenceDays"] == "30" and item["properties"]["provisioningState"] == "Succeeded")
    return item["properties"]


def number(n, floor=0):
    need(type(n) is int and floor <= n <= 10**17)
    return n


def timestamp_ns(value):
    # Absolute UTC timestamp, unlike the bounded quantities used in cost().
    need(type(value) is int and 0 <= value < 1 << 63)
    return value


def cost(r, tariff):
    """Integer micro-USD. Add a conservative hour for crossing a metering boundary."""
    need(tariff["currency"] == "USD" and tariff["region"] == REGION and tariff["unit"] == "micro"
         and tariff["unpriced"] == [] and tariff["unaccounted_compute"] == [])
    p.digest(tariff["source_sha256"])
    rates = tariff["rates_microusd"]
    def rate(k):
        return number(rates[k], 1)
    seconds = p.epoch(r["work_until"])-p.epoch(r["issued_at"])
    need(seconds > 0)
    retained = number(r["retention_seconds"], 30*86400)
    need(retained >= seconds and r["continuing_cost_reviewed"] is True)
    need(rate("nat_hour") >= 45000 and rate("ip_hour") >= 5000 and rate("nat_gb") >= 45000)
    hours = (retained+3599)//3600 + 1
    aci = number(r["additional_compute_seconds"], 1)
    need(aci + number(r["used_seconds"]) <= 259200 and aci <= seconds)
    # Reserve 2 GiB for the 1.5 GiB job, plus pull, retained resources and shutdown margin.
    bill = dict(nat=hours*rate("nat_hour"), public_ip=hours*rate("ip_hour"),
                data=number(tariff["reserved_gb"], 1)*rate("nat_gb"),
                aci=(aci*(rate("aci_cpu_hour")+2*rate("aci_gib_hour"))+3599)//3600,
                other=number(tariff["extra_microusd"], 1))
    need(sum(bill.values()) <= number(r["reserve_microusd"], 1)
         and r["reserve_microusd"]+number(r["committed_microusd"]) <= 75000000)
    return bill


def paths(group):
    api = group+"/providers/"
    net = api+"Microsoft.Network/"
    vnet = net+"virtualNetworks/vnet-"+CAMPAIGN
    return dict(vnet=vnet, nodes=vnet+"/subnets/aks-nodes", subnet=vnet+"/subnets/trg-private-aci",
                nsg=net+"networkSecurityGroups/nsg-trg31-private",
                nat=net+"natGateways/nat-trg31-private-out", ip=net+"publicIPAddresses/pip-trg31-private-out",
                identity=api+"Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-private",
                cluster=api+"Microsoft.ContainerService/managedClusters/aks-trg31-19d3b7b",
                registry=api+"Microsoft.ContainerRegistry/registries/"+REGISTRY,
                aci=api+DELEGATE+"/aci-trg31-private-")


def dns(r, inv):
    zone = inv["zone"]
    label = zone["name"]
    need(label == p.ZONE[1:] or label.endswith(p.ZONE))
    prefix = r["group_id"]+"-nodes/providers/Microsoft.Network/privateDnsZones/"+label
    ident(zone, prefix)
    need(zone["properties"]["provisioningState"] == "Succeeded")
    matches = inv["links"]
    need(len(matches) == 1)
    link = matches[0]
    ident(link, prefix+"/virtualNetworkLinks/"+link["name"])
    lp = link["properties"]
    need(lp["registrationEnabled"] is False and lp["virtualNetworkLinkState"] == "Completed"
         and lp["provisioningState"] == "Succeeded")
    ident(lp["virtualNetwork"], paths(r["group_id"])["vnet"])
    record = inv["record"]
    name = record["name"]
    need(name+"."+label == r["fqdn"])
    ident(record, prefix+"/A/"+name)
    need(record["properties"]["aRecords"] == [{"ipv4Address":r["api_ip"]}])


def rules(ip):
    # Independent expected tuples, not generated from the provider configuration.
    return dict([
        ("deny-in", (100, "Inbound", "*", "*", "*", "Deny")),
        ("dns-udp", (100, "Outbound", "Udp", "53", "AzurePlatformDNS", "Allow")),
        ("dns-tcp", (101, "Outbound", "Tcp", "53", "AzurePlatformDNS", "Allow")),
        ("identity", (102, "Outbound", "Tcp", "80", "AzurePlatformIMDS", "Allow")),
        ("api-private", (103, "Outbound", "Tcp", "443", ip+"/32", "Allow")),
        ("registry", (104, "Outbound", "Tcp", "443", "AzureContainerRegistry", "Allow")),
        ("layers", (105, "Outbound", "Tcp", "443", "Storage.FranceCentral", "Allow")),
        ("deny-out", (200, "Outbound", "*", "*", "*", "Deny")),
    ])


def isolation(r, inv, names, subnet):
    sp = subnet["properties"]
    need(sp["addressPrefix"] == PROBE and sp["defaultOutboundAccess"] is False
         and not any(sp.get(k) for k in ("routeTable","privateEndpoints","serviceEndpoints",
                                          "serviceEndpointPolicies","ipAllocations","addressPrefixes")))
    ident(sp["natGateway"], names["nat"])
    ident(sp["networkSecurityGroup"], names["nsg"])
    [delegation] = sp["delegations"]
    need(delegation["properties"]["serviceName"] == DELEGATE)
    nat = tagged(inv["nat"], names["nat"])
    [public] = nat["publicIpAddresses"]
    ident(public, names["ip"])
    [bound] = nat["subnets"]
    ident(bound, names["subnet"])
    need(inv["nat"]["sku"]["name"] == "Standard" and not nat.get("publicIpPrefixes")
         and nat["idleTimeoutInMinutes"] == 4)
    ip = tagged(inv["ip"], names["ip"])
    ident(ip["natGateway"], names["nat"])
    need(inv["ip"]["sku"]["name"] == "Standard" and ip["publicIPAllocationMethod"] == "Static"
         and ip["publicIPAddressVersion"] == "IPv4" and not ip.get("ipConfiguration") and not ip.get("dnsSettings"))
    nsg = tagged(inv["nsg"], names["nsg"])
    [bound] = nsg["subnets"]
    ident(bound, names["subnet"])
    expected = rules(r["api_ip"])
    for rule in nsg["securityRules"]:
        body = rule["properties"]
        values = tuple(body[k] for k in ("priority","direction","protocol","destinationPortRange",
                                           "destinationAddressPrefix","access"))
        need(values == expected.pop(rule["name"]) and body["sourcePortRange"] == "*"
             and body["sourceAddressPrefix"] == "*" and body["provisioningState"] == "Succeeded"
             and not any(body.get(k) for k in ("sourcePortRanges","destinationPortRanges","sourceAddressPrefixes",
                            "destinationAddressPrefixes","sourceApplicationSecurityGroups","destinationApplicationSecurityGroups")))
    need(not expected and not nsg.get("networkInterfaces"))


def topology(r, inv, after=False):
    names = paths(r["group_id"])
    need(inv["nextLink"] is None and inv["foreign_links"] == [] and inv["unexpected_resources"] == []
         and inv["effective_invokers"] == [] and inv["public_services"] == [])
    v = tagged(inv["vnet"], names["vnet"])
    need(v["addressSpace"]["addressPrefixes"] == ["10.182.0.0/20"] and v["virtualNetworkPeerings"] == []
         and not (v.get("dhcpOptions") or {}).get("dnsServers"))
    subnets = {x["id"].lower(): x for x in v["subnets"]}
    configured = r["stage"] == "probe"
    need(len(subnets) == len(v["subnets"]) == (2 if configured else 1))
    nodes = subnets[names["nodes"].lower()]["properties"]
    need(nodes["addressPrefix"] == str(p.NODES) and nodes["defaultOutboundAccess"] is False
         and not nodes.get("natGateway") and not nodes.get("delegations") and not nodes.get("routeTable"))
    cp = tagged(inv["cluster"], names["cluster"])
    endpoint = cp["apiServerAccessProfile"]
    need(cp["privateFQDN"] == r["fqdn"] and cp["nodeResourceGroup"] == GROUP+"-nodes"
         and endpoint["enablePrivateCluster"] is True and endpoint["enablePrivateClusterPublicFQDN"] is False
         and endpoint["disableRunCommand"] is True and cp["disableLocalAccounts"] is True
         and cp["enableRBAC"] is True and cp["aadProfile"]["enableAzureRBAC"] is True
         and cp["resourceUID"] and p.sha(cp["resourceUID"].lower().encode("ascii")) == r["cluster_uid_sha256"])
    [pool] = cp["agentPoolProfiles"]
    need(pool["vnetSubnetID"].lower() == names["nodes"].lower() and pool["enableNodePublicIP"] is False)
    dns(r, inv)
    if configured:
        isolation(r, inv, names, subnets[names["subnet"].lower()])
        ident(inv["identity"], names["identity"])
        ident_props = inv["identity"]["properties"]
        need(ident_props["principalId"] == r["principal_id"] and ident_props["clientId"] == r["client_id"]
             and inv["identity"]["tags"]["campaign"] == CAMPAIGN and inv["identity"]["tags"]["owner"] == "trg31-research")
        need(inv["subnet_consumers"] == ([names["aci"]+r["attempt"]] if after else []))
    else:
        need(not after and inv["reserved_names_present"] == [] and inv["subnet_consumers"] == [])


def permissions(r, auth):
    need(auth["unresolved"] == [] and auth["inherited_conflicts"] == [] and auth["extra_assignments"] == [])
    if r["stage"] == "network":
        need(auth["state"] == "proposed" and auth["effective"] == [])
        return
    need(auth["state"] == "verified" and auth["principal_id"] == r["principal_id"])
    names = paths(r["group_id"])
    need(auth["effective"] == [
        dict(scope=names["cluster"], actions=[], data_actions=[ROLE]),
        dict(scope=names["registry"], actions=["Microsoft.ContainerRegistry/registries/pull/read"], data_actions=[]),
    ])


def check(r, inventory, tariff, auth, now):
    need(r["schema"] == "trg.aks.path/1" and r["campaign"] == CAMPAIGN and r["plan"] == PLAN
         and r["stage"] in ("network", "probe")
         and re.fullmatch("/subscriptions/"+p.GUID+"/resourceGroups/"+GROUP, r["group_id"])
         and re.fullmatch(p.GUID, r["actor_id"]) and all(r[k] is True for k in
            ("scope_reviewed","cost_reviewed","nat_authorized","external_stop")))
    issued, valid, work_until = [p.epoch(r[k]) for k in ("issued_at","valid_until","work_until")]
    need(p.epoch("2026-12-29T22:00:00Z") <= issued <= now < valid <= issued+900
         and valid < work_until <= p.epoch(TTL) and now-900 <= p.epoch(inventory["as_of"]) <= issued)
    for k in ("amendment_sha256", "rbac_sha256", "tariff_sha256", "inventory_sha256", "cluster_uid_sha256"):
        p.digest(r[k])
    need(r["rbac_sha256"] == pin(auth) and r["tariff_sha256"] == pin(tariff)
         and r["inventory_sha256"] == pin(inventory))
    p.endpoint(r["fqdn"], r["api_ip"])
    if r["stage"] == "probe":
        need(r["aci_guard_verified"] is True and r["direct_grants_verified"] is True
             and re.fullmatch("[a-f0-9]{12}", r["attempt"]))
        ids = [r[k] for k in ("client_id","principal_id","actor_id")]
        need(len(set(ids)) == 3 and all(re.fullmatch(p.GUID, s) and s.strip("-0") for s in ids))
        p.digest(r["image_sha256"])
        p.pem(r["ca_b64"], r["ca_sha256"])
    permissions(r, auth)
    topology(r, inventory)
    return cost(r, tariff)

def finished(r, inv, receipt, now):
    need(r["stage"] == "probe")
    topology(r, inv, after=True)
    names = paths(r["group_id"])
    item = inv["job"]
    cp = tagged(item, names["aci"]+r["attempt"])
    need(item["identity"]["type"] == "UserAssigned" and len(item["identity"]["userAssignedIdentities"]) == 1
         and next(iter(item["identity"]["userAssignedIdentities"])).lower() == names["identity"].lower())
    need(cp["osType"] == "Linux" and cp["restartPolicy"] == "Never" and not cp.get("volumes")
         and not cp.get("initContainers") and not cp.get("diagnostics")
         and cp["dnsConfig"]["nameServers"] == ["168.63.129.16"])
    [subnet] = cp["subnetIds"]
    ident(subnet, names["subnet"])
    ip = cp.get("ipAddress") or {}
    need(not ip or ip.get("type") == "Private" and not ip.get("ports") and not ip.get("fqdn")
         and not ip.get("dnsNameLabel") and p.ipaddress.ip_address(ip["ip"]) in p.ipaddress.ip_network(PROBE))
    [pull] = cp["imageRegistryCredentials"]
    registry = REGISTRY+".azurecr.io"
    need(pull["server"] == registry and pull["identity"].lower() == names["identity"].lower()
         and not pull.get("username") and not pull.get("password"))
    [container] = cp["containers"]
    job = container["properties"]
    need(container["name"] == "probe" and job["image"] == registry+"/trg/private-check@sha256:"+r["image_sha256"]
         and not any(job.get(k) for k in ("ports","command","volumeMounts","livenessProbe","readinessProbe"))
         and job["resources"]["requests"]["cpu"] == 1 and job["resources"]["requests"]["memoryInGB"] == 1.5)
    environment = {entry["name"]:entry["value"] for entry in job["environmentVariables"]}
    need(len(environment) == len(job["environmentVariables"]) and environment == dict(
        AZURE_CLIENT_ID=r["client_id"], TRG_PRIVATE_FQDN=r["fqdn"], TRG_PRIVATE_ADDRESS=r["api_ip"],
        TRG_CA_PEM_B64=r["ca_b64"], TRG_UID_SHA256=r["cluster_uid_sha256"], TRG_CA_SHA256=r["ca_sha256"],
        TRG_EXPIRES=r["valid_until"], TRG_REVIEW_SHA256=pin(r)))
    state = job["instanceView"]["currentState"]
    need(state["state"] == "Terminated" and state["exitCode"] == 0 and not job["instanceView"]["restartCount"])
    need(receipt["schema"] == "trg.aks.path-check/1" and receipt["scope"] == "one-namespace-get"
         and receipt["passed"] is True and receipt["approved_cluster_uid_sha256"] == r["cluster_uid_sha256"]
         and receipt["review_sha256"] == pin(r))
    p.digest(receipt["observed_system_uid_sha256"])
    start, end = timestamp_ns(receipt["started_ns"]), timestamp_ns(receipt["ended_ns"])
    observed = p.epoch(inv["as_of"])
    need(p.epoch(r["issued_at"])*10**9 <= start <= end < p.epoch(r["valid_until"])*10**9
         and end < (observed+1)*10**9 and now-900 <= observed <= now < p.epoch(r["work_until"]))
    return dict(scope="private-api-one-namespace", cluster_uid_sha256=r["cluster_uid_sha256"],
                system_uid_sha256=receipt["observed_system_uid_sha256"], review_sha256=pin(r),
                receipt_sha256=pin(receipt), after_sha256=pin(inv), private_route_observed=True)


def validate(bundle, trusted, now):
    r = bundle["review"]
    need(pin(r) == p.digest(trusted))
    post = "after" in bundle or "receipt" in bundle
    when = p.epoch(r["issued_at"]) if post else now
    bill = check(r, bundle["inventory"], bundle["tariff"], bundle["rbac"], when)
    result = dict(phase="after" if post else "before", scope=r["stage"], change_permission=False,
                  review_sha256=pin(r), minimum_reserve_microusd=bill)
    if post:
        result["observation"] = finished(r, bundle["after"], bundle["receipt"], now)
    return result


def main():
    try:
        need(len(sys.argv) == 2)
        raw = sys.stdin.buffer.read((8 << 20)+1)
        need(len(raw) <= 8 << 20)
        result = validate(p.decode(raw), sys.argv[1], int(time.time()))
    except Exception:
        print('{"verified":false,"change_permission":false}')
        return 2
    print(pack(dict(result, verified=True)).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
