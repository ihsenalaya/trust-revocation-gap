#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""All control-plane samples are synthetic. No Azure resource or live DNS is required."""
import base64
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify as v
import probe as p

T = p.epoch("2026-12-30T12:00:00Z")


def uid(i):
    return str(i)*8+"-1111-2222-3333-444444444444"


def arm(name, **obj):
    return dict(id=name, location=v.REGION, tags=dict(campaign=v.CAMPAIGN, owner="trg31-research",
                purpose="isolated-lab", limitEUR="30", evidenceDays="30", expiry=v.TTL),
                properties=dict(obj, provisioningState="Succeeded"))


def fixture():
    group = "/subscriptions/"+uid(1)+"/resourceGroups/"+v.GROUP
    ids = v.paths(group)
    z = p.ZONE[1:]
    zone = group+"-nodes/providers/Microsoft.Network/privateDnsZones/"+z
    ip = "10.182.0.5"
    host = "sample."+z
    authority = b"-----BEGIN CERTIFICATE-----\nU1lOVEhFVElD\n-----END CERTIFICATE-----\n"
    cluster = arm(ids["cluster"], privateFQDN=host, nodeResourceGroup=v.GROUP+"-nodes",
                  apiServerAccessProfile=dict(enablePrivateCluster=True, enablePrivateClusterPublicFQDN=False,
                                              disableRunCommand=True), resourceUID=uid(2), enableRBAC=True,
                  disableLocalAccounts=True, aadProfile=dict(enableAzureRBAC=True),
                  agentPoolProfiles=[dict(vnetSubnetID=ids["nodes"], enableNodePublicIP=False)])
    subnet = arm(ids["subnet"], addressPrefix=v.PROBE, defaultOutboundAccess=False,
                 networkSecurityGroup=dict(id=ids["nsg"]), natGateway=dict(id=ids["nat"]),
                 delegations=[dict(properties=dict(serviceName=v.DELEGATE))])
    nodes = arm(ids["nodes"], addressPrefix=str(p.NODES), defaultOutboundAccess=False)
    vnet = arm(ids["vnet"], subnets=[nodes, subnet], virtualNetworkPeerings=[],
               addressSpace=dict(addressPrefixes=["10.182.0.0/20"]))
    nat = arm(ids["nat"], publicIpAddresses=[dict(id=ids["ip"])], subnets=[dict(id=ids["subnet"])],
              idleTimeoutInMinutes=4)
    nat["sku"] = dict(name="Standard")
    pip = arm(ids["ip"], natGateway=dict(id=ids["nat"]), publicIPAllocationMethod="Static",
              publicIPAddressVersion="IPv4")
    pip["sku"] = dict(name="Standard")
    links = [dict(id=zone+"/virtualNetworkLinks/link", name="link", properties=dict(
        registrationEnabled=False, virtualNetworkLinkState="Completed", provisioningState="Succeeded",
        virtualNetwork=dict(id=ids["vnet"])))]
    rule_set = []
    for name, (priority, direction, protocol, port, dest, access) in v.rules(ip).items():
        rule_set.append(dict(name=name, properties=dict(priority=priority, direction=direction, protocol=protocol,
             destinationPortRange=port, destinationAddressPrefix=dest, access=access, sourceAddressPrefix="*",
             sourcePortRange="*", provisioningState="Succeeded")))
    nsg = arm(ids["nsg"], subnets=[dict(id=ids["subnet"])], securityRules=rule_set)
    inv = dict(vnet=vnet, cluster=cluster, nat=nat, ip=pip, nsg=nsg, links=links,
               zone=dict(id=zone, name=z, properties=dict(provisioningState="Succeeded")),
               record=dict(id=zone+"/A/sample", name="sample", properties=dict(aRecords=[dict(ipv4Address=ip)])),
               identity=arm(ids["identity"], principalId=uid(3), clientId=uid(4)), effective_invokers=[],
               public_services=[], nextLink=None, unexpected_resources=[], foreign_links=[],
               subnet_consumers=[], as_of="2026-12-30T12:00:00Z")
    auth = dict(unresolved=[], inherited_conflicts=[], extra_assignments=[], state="verified", principal_id=uid(3),
                effective=[dict(scope=ids["cluster"], actions=[], data_actions=[v.ROLE]),
                           dict(scope=ids["registry"], actions=["Microsoft.ContainerRegistry/registries/pull/read"],
                                data_actions=[])])
    prices = dict(region=v.REGION, unit="micro", currency="USD", unpriced=[], unaccounted_compute=[],
                  source_sha256="b"*64, reserved_gb=2, extra_microusd=10,
                  rates_microusd=dict(nat_hour=45000, ip_hour=5000, nat_gb=45000, aci_cpu_hour=3600, aci_gib_hour=1800))
    review = dict(schema="trg.aks.path/1", campaign=v.CAMPAIGN, group_id=group, plan=v.PLAN,
                  stage="probe", actor_id=uid(5), principal_id=uid(3), client_id=uid(4),
                  scope_reviewed=True, cost_reviewed=True, nat_authorized=True, external_stop=True,
                  amendment_sha256="a"*64, rbac_sha256=v.pin(auth), tariff_sha256=v.pin(prices),
                  inventory_sha256=v.pin(inv), cluster_uid_sha256=p.sha(uid(2).encode()), fqdn=host, api_ip=ip,
                  image_sha256="c"*64, ca_b64=base64.b64encode(authority).decode(), ca_sha256=p.sha(authority),
                  attempt="123456789abc", aci_guard_verified=True, direct_grants_verified=True,
                  used_seconds=100, additional_compute_seconds=120, committed_microusd=1000000, reserve_microusd=37000000,
                  retention_seconds=2592000, continuing_cost_reviewed=True,
                  issued_at=inv["as_of"], valid_until="2026-12-30T12:10:00Z", work_until="2026-12-30T13:00:00Z")
    return dict(review=review, inventory=inv, tariff=prices, rbac=auth)


def observed(bundle):
    r = bundle["review"]
    ids = v.paths(r["group_id"])
    inv = deepcopy(bundle["inventory"])
    name = ids["aci"]+r["attempt"]
    inv.update(subnet_consumers=[name], as_of="2026-12-30T12:02:00Z")
    job = dict(image=v.REGISTRY+".azurecr.io/trg/private-check@sha256:"+r["image_sha256"],
               resources=dict(requests=dict(cpu=1, memoryInGB=1.5)), instanceView=dict(
                   currentState=dict(state="Terminated", exitCode=0), restartCount=0))
    env = dict(AZURE_CLIENT_ID=r["client_id"], TRG_PRIVATE_FQDN=r["fqdn"], TRG_PRIVATE_ADDRESS=r["api_ip"],
               TRG_CA_PEM_B64=r["ca_b64"], TRG_UID_SHA256=r["cluster_uid_sha256"], TRG_CA_SHA256=r["ca_sha256"],
               TRG_EXPIRES=r["valid_until"], TRG_REVIEW_SHA256=v.pin(r))
    job["environmentVariables"] = [dict(name=k, value=value) for k, value in env.items()]
    inv["job"] = arm(name, osType="Linux", restartPolicy="Never", subnetIds=[dict(id=ids["subnet"])],
            dnsConfig=dict(nameServers=["168.63.129.16"]), ipAddress=dict(type="Private", ip="10.182.1.4"),
            imageRegistryCredentials=[dict(server=v.REGISTRY+".azurecr.io", identity=ids["identity"])],
            containers=[dict(name="probe", properties=job)])
    inv["job"]["identity"] = dict(type="UserAssigned", userAssignedIdentities={ids["identity"]: {}})
    receipt = dict(schema="trg.aks.path-check/1", scope="one-namespace-get", passed=True,
                   approved_cluster_uid_sha256=r["cluster_uid_sha256"], observed_system_uid_sha256="4"*64,
                   review_sha256=v.pin(r), started_ns=(T+65)*10**9, ended_ns=(T+68)*10**9)
    bundle.update(after=inv, receipt=receipt)
    return bundle


class Private(unittest.TestCase):
    def setUp(self):
        self.b = fixture()
        self.r = self.b["review"]
        self.inv = self.b["inventory"]

    def validate(self):
        self.r.update(inventory_sha256=v.pin(self.inv), rbac_sha256=v.pin(self.b["rbac"]),
                      tariff_sha256=v.pin(self.b["tariff"]))
        return v.validate(self.b, v.pin(self.r), T+140)

    def test_scoped(self):
        self.assertFalse(self.validate()["change_permission"])
        observed(self.b)
        self.assertTrue(self.validate()["observation"]["private_route_observed"])

    def test_utc_ns_not_a_cost(self):
        stamp = T*10**9 + 1
        self.assertGreater(stamp, 10**17)
        self.assertEqual(v.timestamp_ns(stamp), stamp)
        with self.assertRaises(p.Refused):
            v.number(stamp)
        for bad in (False, 1.0, -1, 1 << 63, str(stamp)):
            with self.subTest(bad=bad), self.assertRaises(p.Refused):
                v.timestamp_ns(bad)

    def test_time_units_order_and_limits(self):
        observed(self.b)
        receipt = self.b["receipt"]
        for change in (dict(started_ns=T), dict(started_ns=T*10**6),
                       dict(started_ns=(T+69)*10**9), dict(ended_ns=(T+121)*10**9),
                       dict(ended_ns=(T+600)*10**9), dict(ended_ns=True)):
            self.b["receipt"] = {**receipt, **change}
            with self.subTest(change=change), self.assertRaises(p.Refused):
                self.validate()

    def test_initial_network_only(self):
        self.r["stage"] = "network"
        self.inv["vnet"]["properties"]["subnets"].pop()
        self.inv["reserved_names_present"] = []
        for name in ("identity", "nat", "ip", "nsg"):
            del self.inv[name]
        self.b["rbac"].update(state="proposed", effective=[])
        self.assertEqual(self.validate()["scope"], "network")

    def test_external_pin(self):
        with self.assertRaises(p.Refused):
            v.validate(self.b, "8"*64, T)

    def test_cost_rounding(self):
        self.assertEqual(self.validate()["minimum_reserve_microusd"],
                         dict(nat=32445000, public_ip=3605000, data=90000, aci=240, other=10))
        self.r["reserve_microusd"] = 36140249
        with self.assertRaises(p.Refused):
            self.validate()

    def test_no_assumed_removal(self):
        self.r["retention_seconds"] = 7*86400
        with self.assertRaises(p.Refused):
            self.validate()
        self.r["retention_seconds"] = 65*86400
        self.r["reserve_microusd"] = 80000000
        with self.assertRaises(p.Refused):
            self.validate()

    def test_approval_is_mandatory(self):
        for field in ("nat_authorized", "cost_reviewed", "external_stop", "direct_grants_verified"):
            self.r[field] = False
            with self.subTest(field=field), self.assertRaises(p.Refused):
                self.validate()
            self.r[field] = True

    def test_deny_drift(self):
        for group, key, value in (("vnet", "virtualNetworkPeerings", ["other"]),
                ("nat", "publicIpPrefixes", ["unexpected"]), ("ip", "ipConfiguration", {"id":"public"}),
                ("identity", "clientId", uid(7)), ("record", "aRecords", [{"ipv4Address":"10.182.0.99"}])):
            obj = self.inv[group]["properties"]
            previous = deepcopy(obj)
            obj[key] = value
            with self.subTest(group=group), self.assertRaises(p.Refused):
                self.validate()
            self.inv[group]["properties"] = previous

    def test_no_runcommand(self):
        self.inv["cluster"]["properties"]["apiServerAccessProfile"]["disableRunCommand"] = False
        with self.assertRaises(p.Refused):
            self.validate()

    def test_transfer_nat_to_nodes(self):
        self.inv["vnet"]["properties"]["subnets"][0]["properties"]["natGateway"] = {"id":"shared"}
        with self.assertRaises(p.Refused):
            self.validate()

    def test_network_allow_wider(self):
        obj = self.inv["nsg"]["properties"]["securityRules"]
        for rule in obj:
            original = deepcopy(rule)
            rule["properties"]["access"] = "Allow"
            rule["properties"]["destinationAddressPrefix"] = "*"
            with self.subTest(name=rule["name"]), self.assertRaises(p.Refused):
                self.validate()
            rule.update(original)

    def test_no_secret_access(self):
        self.b["rbac"]["effective"][0]["data_actions"].append("Microsoft.ContainerService/managedClusters/secrets/read")
        with self.assertRaises(p.Refused):
            self.validate()

    def test_job_public_and_ports(self):
        for ip in (dict(type="Public", ip="203.0.113.1"),
                   dict(type="Private", ip="10.182.1.4", ports=[dict(port=443)])):
            observed(self.b)
            self.b["after"]["job"]["properties"]["ipAddress"] = ip
            with self.subTest(ip=ip), self.assertRaises(p.Refused):
                self.validate()

    def test_injected_command(self):
        observed(self.b)
        self.b["after"]["job"]["properties"]["containers"][0]["properties"]["command"] = ["other"]
        with self.assertRaises(p.Refused):
            self.validate()

    def test_job_replayed(self):
        observed(self.b)
        self.b["receipt"]["review_sha256"] = "8"*64
        with self.assertRaises(p.Refused):
            self.validate()

    def test_wrong_namespace(self):
        obj = dict(kind="Namespace", apiVersion="v1", metadata=dict(name="kube-system", uid=uid(6)),
                   status=dict(phase="Active"))
        self.assertEqual(p.inspect_namespace(obj), p.sha(uid(6).encode()))
        obj["metadata"]["name"] = "default"
        with self.assertRaises(p.Refused):
            p.inspect_namespace(obj)

    def test_dns_mixed(self):
        with mock.patch.object(p.socket, "getaddrinfo") as get:
            get.return_value = [(p.socket.AF_INET, 1, 0, "", ("10.182.0.5", 443))]
            p.resolve(self.r["fqdn"], self.r["api_ip"])
            get.return_value.append((p.socket.AF_INET, 1, 0, "", ("203.0.113.1", 443)))
            with self.assertRaises(p.Refused):
                p.resolve(self.r["fqdn"], self.r["api_ip"])

    def test_pem_not_key(self):
        raw = b"-----BEGIN UNTRUSTED-----\nU1lOVEhFVElD\n-----END UNTRUSTED-----\n"
        with self.assertRaises(p.Refused):
            p.pem(base64.b64encode(raw), p.sha(raw))


if __name__ == "__main__":
    unittest.main()
