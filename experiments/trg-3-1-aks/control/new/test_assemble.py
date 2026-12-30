"""Doubles purement logiciels. Les tests ne déclenchent aucun GET ni création de pièce."""
from copy import deepcopy
import hashlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import uuid

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE))
import admit as a
from new.assemble import from_arm

PAYLOAD = b'{"fixture":true}\n'


def key(k):
    return str(uuid.UUID(int=k))


def setup():
    identity = dict(campaign=a.CAMPAIGN, environmentName="AzureCloud", state="Enabled", name="FHIR",
                    phase="initial", mode="create", subscription_id=key(1), tenant_id=key(2), actor_id=key(3))
    sub = "/subscriptions/"+key(1)
    root = sub+"/resourceGroups/rg-"+a.CAMPAIGN
    prefix = root+"/providers/"
    role_guid = str(uuid.UUID(bytes_le=hashlib.sha256((root+"/append-verify").encode()).digest()[:16]))
    role_id = sub+"/providers/Microsoft.Authorization/roleDefinitions/"+role_guid
    permissions = dict(actions=[], notActions=[], notDataActions=[],
                       dataActions=["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/"+op
                                    for op in ("read","write")])
    role = dict(id=role_id, properties=dict(roleName=a.CAMPAIGN+"-append-verify", type="CustomRole",
                                           assignableScopes=[root],permissions=[permissions]))
    tags = dict(campaign=a.CAMPAIGN)
    registry = dict(id=prefix+"Microsoft.ContainerRegistry/registries/trg31img19d3b7b261229",
                    location=a.REGION,tags=tags,properties=dict(adminUserEnabled=False,
                    anonymousPullEnabled=False, roleAssignmentMode="LegacyRegistryPermissions",
                    provisioningState="Succeeded"))
    accounts, blobs = [], []
    for i,account in enumerate((a.A,a.B)):
        evidence = dict(publicAccess="None", allowProtectedAppendWrites=False, immutabilityDays=30)
        containers = dict(evidence=evidence)
        if account==a.A:
            containers["tfstate"] = {"publicAccess":"None"}
        accounts.append(dict(id=prefix+"Microsoft.Storage/storageAccounts/"+account, name=account,
                             tags=tags, location=a.REGION, kind="StorageV2", containers=containers,
                             properties=dict(allowSharedKeyAccess=False, allowBlobPublicAccess=False,
                                             minimumTlsVersion="TLS1_2", supportsHttpsTrafficOnly=True)))
        headers = {"X-Ms-Server-Encrypted":"true","x-ms-request-id":key(i+4),"Content-Length":str(len(PAYLOAD))}
        blobs.append(dict(url="https://"+account+".blob.core.windows.net/evidence/test/plan.jsonl",
                          headers=headers, status=200, body=PAYLOAD))
    lab = {"group.json":dict(id=root,tags=tags,location=a.REGION),
           "target-presence.json":{"http":404}, "accounts.json":dict(accounts=accounts),
           "append-role.json":role, "acr.json":registry,
           "lab-resources.json":dict(campaign=a.CAMPAIGN,nextLink=None,resources=[registry])}
    cmp = dict(campaign=a.CAMPAIGN,nextLink=None,examined_networks=1,examined_prefixes=1,
               own_network_present=False,conflicts=dict(vnet=0,pods=0,services=0),
               requested={k:a.NETWORK[k] for k in ("vnet","pods","services")})
    regional = {"nodes-group.json":{"http":404},"network-overlap.json":cmp,
                "versions.json":dict(location=a.REGION,values=[{"patchVersions":{"1.35.10":{}}}])}
    other = dict(blobs=blobs, tfstate=dict(account=a.A, container="tfstate", authentication="Entra",
                 effective_writers=[key(3)], evidence_sha256=a.sha(b"test")),
                 network=dict(campaign=a.CAMPAIGN,reserved=a.NETWORK,comparison_sha256=a.sha(a.pack(cmp)),
                              peerings=[],foreign_routes=[],gateways=[],foreign_links=[],exposed_services=[]))
    return lab, regional, identity, {}, other


class Tests(unittest.TestCase):
    def setUp(self):
        # Le témoin logiciel n'est accepté que dans ce processus de test.
        swap = patch.object(a,"PLAN", a.sha(PAYLOAD))
        swap.start()
        self.addCleanup(swap.stop)
        self.args = setup()
        self.lab, self.regional, self.identity, self.sources, self.other = self.args

    def test_partial_inputs(self):
        files,report = from_arm({},{},{},{},{})
        self.assertEqual(files,{})
        self.assertEqual(set(report["pieces"].values()),{"MISSING"})
        self.assertFalse(report["authorizes_aks"])

    def test_deep_copy_and_canonical_role(self):
        original = deepcopy(self.args)
        files,report = from_arm(*self.args)
        self.assertEqual(self.args,original)
        self.assertEqual(files["a-plan.jsonl"],PAYLOAD)
        self.assertEqual(files["b-plan.jsonl"],PAYLOAD)
        self.assertNotIn("resourceGroups",files["append-role.json"]["id"])
        self.assertEqual(files["append-role.json"]["id"].split("/")[-1],files["identity.json"]["append_role_guid"])
        self.assertEqual(files["ownership.json"]["nodes_group_http"],404)
        self.assertEqual(files["network.json"]["comparison_sha256"],a.sha(a.pack(files["network-overlap.json"])))
        self.assertNotIn("isPreview",files["versions.json"]["values"][0])
        self.assertIn("versions.patch_non_preview",report["gaps"])
        self.assertEqual(report["decision"],"NOT_EVALUATED")
        files["accounts.json"]["accounts"][0]["containers"]["tfstate"]["publicAccess"]="Blob"
        self.assertEqual(self.args,original)

    def test_no_extra_rights_or_wrong_scope(self):
        for variant in ("extra","wrong","guid","path"):
            lab,reg,ident,sources,extra = setup()
            role = lab["append-role.json"]
            if variant=="extra":
                role["properties"]["permissions"][0]["actions"].append("*")
            elif variant=="wrong":
                role["properties"]["assignableScopes"].append("/another")
            elif variant=="guid":
                role["id"]=role["id"].rsplit("/",1)[0]+"/"+key(8)
            else:
                role["id"]=lab["group.json"]["id"]+"/providers/"+role["id"].split("/providers/")[1]
            files, report = from_arm(lab,reg,ident,sources,extra)
            self.assertNotIn("append-role.json",files)
            self.assertEqual(report["pieces"]["append-role.json"],"INCONSISTENT")

    def test_scoped_read(self):
        role = self.lab.pop("append-role.json")
        path = self.lab["group.json"]["id"]+"/providers/"+role["id"].split("/providers/")[1]
        self.other["role_read"]=dict(path=path+"?api-version=2022-04-01",status=200,body=a.pack(role))
        self.assertEqual(from_arm(*self.args)[0]["append-role.json"],role)
        self.other["role_read"]["path"]=role["id"]+"?api-version=2022-04-01"
        self.assertNotIn("append-role.json",from_arm(*self.args)[0])

    def test_adverse_encryption_preserved(self):
        self.other["blobs"][0]["headers"]["X-Ms-Server-Encrypted"]="false"
        result = from_arm(*self.args)[0]
        self.assertIs(result["accounts.json"]["accounts"][0]["containers"]["evidence"]["serverEncrypted"],False)
        self.assertIs(result["accounts.json"]["accounts"][1]["containers"]["evidence"]["serverEncrypted"],True)

    def test_missing_blob_or_auth_never_filled(self):
        self.other.pop("tfstate")
        self.other.pop("blobs")
        files,report = from_arm(*self.args)
        containers = files["accounts.json"]["accounts"][0]["containers"]
        self.assertNotIn("serverEncrypted",containers["evidence"])
        self.assertNotIn("authentication",containers["tfstate"])
        self.assertEqual(report["pieces"]["accounts.json"],"PARTIAL")

    def test_forged_records_and_duplicate_headers(self):
        for variant in ("alias","sas","range","wrong_body","duplicate","no_header","same_request"):
            raw = deepcopy(self.other)
            blob = raw["blobs"][0]
            if variant=="alias":
                blob["url"]=blob["url"].replace(a.A,"other")
            elif variant=="sas":
                blob["url"]+="?sig=factice"
            elif variant=="range":
                blob["status"]=206
            elif variant=="wrong_body":
                blob["body"]=b"unrelated"
            elif variant=="duplicate":
                blob["headers"]["x-ms-server-encrypted"]="true"
            elif variant=="no_header":
                blob["headers"].pop("X-Ms-Server-Encrypted")
            else:
                blob["headers"]["x-ms-request-id"]=raw["blobs"][1]["headers"]["x-ms-request-id"]
            files,_ = from_arm(self.lab,self.regional,self.identity,self.sources,raw)
            self.assertNotIn("a-plan.jsonl",files)
            self.assertNotIn("serverEncrypted",files["accounts.json"]["accounts"][0]["containers"]["evidence"])

    def test_conflicting_inventory(self):
        self.regional["ownership.json"] = dict(self.lab["lab-resources.json"],nodes_group_http=200)
        files,report = from_arm(*self.args)
        self.assertNotIn("ownership.json",files)
        self.assertEqual(report["pieces"]["ownership.json"],"INCONSISTENT")

    def test_explicit_reservation(self):
        for change in ("missing","changed","unknown"):
            extra = deepcopy(self.other)
            if change=="missing":
                del extra["network"]
            elif change=="changed":
                extra["network"]["comparison_sha256"]=a.sha(b"other")
            else:
                del extra["network"]["peerings"]
            self.assertNotIn("network.json",from_arm(*self.args[:-1],extra)[0])

    def test_cluster_negative_and_positive(self):
        path = self.lab["group.json"]["id"]+"/providers/Microsoft.ContainerService/managedClusters/aks-trg31-19d3b7b"
        self.other["cluster"] = dict(id=path,location=a.REGION,tags={"campaign":a.CAMPAIGN},
             sku={"tier":"Free"}, properties=dict(provisioningState="Failed",apiServerAccessProfile={},
             securityProfile={"workloadIdentity":{"enabled":True}}, agentPoolProfiles=[],networkProfile={},
             ignored="foreign"))
        self.assertNotIn("cluster.json",from_arm(*self.args)[0])
        self.lab["target-presence.json"] = dict(http=200,target={"id":path},state=dict(provisioningState="Failed"))
        result = from_arm(*self.args)[0]["cluster.json"]
        self.assertEqual(result["properties"]["provisioningState"],"Failed")
        self.assertNotIn("ignored",result["properties"])

    def test_source_projection_and_admission_contract(self):
        for name in ("admission","versions","cluster","identity"):
            path = "terraform/cluster/"+name+".tf"
            self.sources[path] = (HERE.parent/path).read_bytes()
        files,_ = from_arm(*self.args)
        self.assertEqual(files["target.json"]["compute"],a.COMPUTE)
        self.assertEqual(files["target.json"]["network"],a.NETWORK)
        class InMemory:
            verified=False
            def get(self,name):
                return files[name]
            def raw(self,name):
                return a.pack(files[name])
        guard=a.Gate(InMemory(),"initial",int(a.ts(a.START)))
        guard.target_inventory()
        guard.acr_rbac_no_admin()
        guard.accounts()
        guard.address_space_reserved()
        guard.no_external_link()
        path = "terraform/cluster/cluster.tf"
        self.sources[path] += b"\nnode_count = 3\n"
        self.assertNotIn("target.json",from_arm(*self.args)[0])


if __name__=="__main__":
    unittest.main()
