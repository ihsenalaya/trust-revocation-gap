"""Tests à blanc, aucune acquisition, jeton ou dépendance tierce."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parent))
import facts as f
import admit as a

TEST_SUB=str(uuid.UUID(int=42))
UNTIL=a.utc(a.ts(a.START)+3600)


def fake_capacity(target):
    resource=target.split("?",1)[0].split("/")[-1]
    if resource=="kubernetesVersions":
        out={"values":[{"version":"1.35","patchVersions":{"1.35.10":{}}}]}
    elif resource=="skus":
        item={"name":a.COMPUTE["vm_size"],"family":"family","locations":[a.REGION],
              "resourceType":"virtualMachines","restrictions":[],"capabilities":[]}
        out={"value":[item]}
    elif resource=="usages":
        names=("cores","family") if "Microsoft.Compute" in target else ("publicIPAddresses","loadBalancers")
        out={"value":[dict(name=dict(value=k),limit=12,currentValue=4) for k in names]}
    elif resource==a.COMPUTE["node_resource_group"]:
        return 404,a.pack(dict(error=dict(code="ResourceGroupNotFound")))
    elif resource in ("virtualNetworks","values"):
        out={"value":[]}
    else:
        return 403,b""
    return 200,a.pack(out)


class Denied:
    def __init__(self):
        self.targets=[]
    def __call__(self,target):
        self.targets.append(target)
        return 403,b""


class Tests(unittest.TestCase):
    def test_scoped_read_returns_subscription_definition(self):
        arm=f.ARM(TEST_SUB,None)
        reader=f.Facts(arm)
        guid=str(uuid.UUID(bytes_le=a.hashlib.sha256((reader.root+"/append-verify").encode()).digest()[:16]))
        role="Microsoft.Authorization/roleDefinitions/"+guid
        canonical=arm.subscription+"/providers/"+role
        rights=dict(actions=[],dataActions=["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/"+op
                                             for op in ("read","write")],notActions=[],notDataActions=[])
        p=dict(roleName=a.CAMPAIGN+"-append-verify",type="CustomRole",
               assignableScopes=[reader.root],permissions=[rights])
        doc=dict(id=canonical,properties=p)
        with patch.object(arm,"get",return_value=doc) as fetch:
            self.assertEqual(reader.append_role()["id"],canonical)
            fetch.assert_called_once_with("append",reader.api+role,"2022-04-01")
            for bad in (reader.api+role, canonical+"a", canonical.replace(TEST_SUB,str(uuid.UUID(int=22)))):
                doc["id"]=bad
                self.assertRaises(ValueError,reader.append_role)
            doc["id"]=canonical
            p["assignableScopes"]=[arm.subscription]
            self.assertRaises(ValueError,reader.append_role)
            p["assignableScopes"]=[reader.root]
            rights["dataActions"].append("*/delete")
            self.assertRaises(ValueError,reader.append_role)
        source=type("Unverified",(),dict(verified=False))()
        gate=a.Gate(source,"initial",0)
        actor=dict(subscription_id=TEST_SUB,tenant_id=TEST_SUB,actor_id=TEST_SUB,append_role_guid=guid)
        with patch.object(gate,"actor",return_value=actor):
            self.assertEqual(gate.ids()["append_role_id"],canonical)
            actor["append_role_guid"]=TEST_SUB
            self.assertRaises(ValueError,gate.ids)

    def test_denials_are_independent(self):
        reader=Denied()
        files,trace=f.public_capacity(reader,TEST_SUB,UNTIL)
        self.assertEqual(len(reader.targets),7)
        self.assertFalse(files)
        self.assertEqual(set(trace["checks"].values()),{"HTTP_403"})
        self.assertNotIn(TEST_SUB,a.pack(trace).decode())

    def test_network_conflict_is_counted_without_addresses(self):
        other=dict(id="foreign",properties=dict(addressSpace=dict(addressPrefixes=[
            "10.182.1.0/24","10.184.42.0/24","2001:db8::/32"])))
        result=f.safe_ranges([other],"self")
        self.assertEqual(result["conflicts"],dict(vnet=1,pods=1,services=0))
        for needle in (b"foreign",b"10.182.1.",b"42.0/24",b"2001:db8"):
            self.assertNotIn(needle,a.pack(result))
        self.assertRaises((KeyError,ValueError),f.safe_ranges,[{}],"self")

    def test_private_aci_cannot_read_other_group_or_subscription(self):
        with patch.object(f.http.client,"HTTPSConnection") as conn:
            arm=f.ARM(TEST_SUB,None)
            other=arm.subscription+"/resourceGroups/other"
            for category,path in (("group",other),("sku",arm.subscription+"/providers/Microsoft.Compute/skus"),
                                  ("group",f.Facts(arm).root+"/../other"),("group",f.Facts(arm).root+"-nodes")):
                self.assertRaises(ValueError,arm.get,category,path,"v")
            conn.assert_not_called()

    def test_all_aci_denials_continue(self):
        class DeniedArm(f.ARM):
            def request(self,kind,target,version,allow_missing=False):
                self.calls.append(dict(kind=kind,status=403,target=target))
                raise ValueError()
        arm=DeniedArm(TEST_SUB,None)
        files,checks=f.lab_only(f.Facts(arm))
        self.assertEqual(len(checks),15)
        self.assertEqual(set(checks.values()),{"HTTP_403"})
        self.assertEqual(files,{})
        for row in arm.calls:
            self.assertTrue(row["target"].startswith(f.Facts(arm).root))
            self.assertIn(row["kind"],f.LAB_READS)

    def test_foreign_page_and_filter_change(self):
        root="/x"
        q={"api-version":"v","$filter":"ok"}
        path=f.endpoint(root,{**q,"$skipToken":"page2"})
        valid="https://"+f.HOST+path
        self.assertEqual(f.continuation(valid,root,q),path)
        for link in (valid.replace(f.HOST,"invalid.example"),valid.replace("https:","http:"),
                     valid.replace("=ok","=other"),valid+"#tail",valid+"&api-version=v",
                     valid.replace("/x?","/y?")):
            self.assertRaises(ValueError,f.continuation,link,root,q)

    def test_absence_has_exact_code(self):
        for status,raw in ((403,b""),(404,b"{}"),(404,a.pack({"error":{"code":"Wrong"}}))):
            files,trace=f.public_capacity(lambda p:(status,raw),TEST_SUB,UNTIL)
            self.assertNotIn("nodes-group.json",files)
            self.assertNotIn("ownership.json",files)
            self.assertNotEqual(trace["checks"]["nodes-group"],"READ")

    def test_partial_does_not_infer_sku_or_authorization(self):
        def read(path):
            if "/skus?" in path:
                raise TimeoutError()
            return fake_capacity(path)
        files,trace=f.public_capacity(read,TEST_SUB,UNTIL)
        self.assertEqual(trace["checks"]["skus"],"UNVERIFIED")
        self.assertEqual(trace["checks"]["quota-network"],"READ")
        self.assertEqual(trace["checks"]["quota-compute"],"READ")
        for missing in ("identity","index","permissions","quota","skus"):
            self.assertNotIn(missing+".json",files)
        self.assertNotIn("isPreview",files["versions.json"]["values"][0])

    def test_numeric_quota_and_ownership(self):
        lab=dict(resources=[],nextLink=None,campaign=a.CAMPAIGN)
        files,trace=f.public_capacity(fake_capacity,TEST_SUB,UNTIL,lab)
        self.assertEqual(set(trace["checks"].values()),{"READ"})
        self.assertEqual(files["ownership.json"]["nodes_group_http"],404)
        self.assertEqual(len(files["quota.json"]["value"]),4)
        self.assertEqual(files["network-overlap.json"]["examined_networks"],0)
        self.assertEqual(files["target-history.json"]["events"],[])

    def test_cycle_does_not_produce_clean_network_proof(self):
        def read(path):
            if "/virtualNetworks?" in path:
                return 200,a.pack({"value":[],"nextLink":"https://"+f.HOST+path})
            return fake_capacity(path)
        files,trace=f.public_capacity(read,TEST_SUB,UNTIL)
        self.assertNotIn("network-overlap.json",files)
        self.assertEqual(trace["checks"]["network-overlap"],"UNVERIFIED")
        self.assertIn("target-history.json",files)

    def test_duplicate_key_cannot_supply_positive_read(self):
        files,trace=f.public_capacity(lambda _: (200,b'{"value":[],"value":[]}'),TEST_SUB,UNTIL)
        self.assertEqual(set(trace["checks"].values()),{"UNVERIFIED"})
        self.assertFalse(files)


if __name__=="__main__":
    unittest.main()
