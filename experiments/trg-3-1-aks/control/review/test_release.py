"""Cross-check of AKS availability. No Azure operations."""
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import admit as a

class Regional(unittest.TestCase):
    def setUp(self):
        row={"version":"1.35","capabilities":{"supportPlan":["KubernetesOfficial"]},
             "patchVersions":{"1.35.10":{"upgrades":["1.36.0"]}}}
        self.v=row
        self.x=dict(region=a.REGION,minor="1.35",patch="1.35.10",ga="2026-03",eol="2027-03",
             as_of=a.START,official="https://learn.microsoft.com/en-us/azure/aks/supported-kubernetes-versions",
             cli=copy.deepcopy(row),rest_alt=copy.deepcopy(row),rest_alt_version="2026-03-01")
        self.r={"release.json":self.x,"versions.json":{"location":a.REGION,"values":[row]}}
        self.now=a.ts(a.START)+2

    def verify(self):
        a.Gate.version_available(self)

    def test_calendar_and_three_reads(self):
        self.verify()
        del self.r["release.json"]
        with self.assertRaises((KeyError,ValueError,TypeError)):self.verify()
        self.v["isPreview"]=False
        self.verify()

    def test_fail_closed(self):
        for row in (self.v,self.x["rest_alt"],self.x["cli"],self.v["patchVersions"]["1.35.10"]):
            for bad in ((True,0) if row is self.x["cli"] else (True,None,0)):
                row["isPreview"]=bad
                with self.assertRaises(ValueError):self.verify()
            del row["isPreview"]
        self.now+=900
        with self.assertRaises(ValueError):self.verify()

    def test_cli_null_only_with_full_corroboration(self):
        self.x["cli"]["isPreview"]=None
        self.verify()
        self.x["rest_alt"]["isPreview"]=True
        with self.assertRaises(ValueError):self.verify()

    def test_no_invented_release(self):
        self.x["cli"]["patchVersions"].clear()
        with self.assertRaises(ValueError):self.verify()

    def test_region_casing_but_not_substring(self):
        row=dict(resourceType="virtualMachines",name=a.COMPUTE["vm_size"],locations=["FranceCentral"],
                 family="StandardDasv7Family",restrictions=[],capabilities=[
                     dict(name=k,value=v) for k,v in (("vCPUs","4"),("MemoryGB","16"),("HyperVGenerations","V2"))])
        self.r["skus.json"]=dict(nextLink=None,value=[row])
        self.assertEqual(a.Gate.sku_available(self),row["family"])
        for bad in (["francecentral-test"],["francesouth"],"FranceCentral",[]):
            row["locations"]=bad
            with self.assertRaises(ValueError):a.Gate.sku_available(self)

    def test_no_implicit_minor(self):
        self.v["version"]="1.34"
        with self.assertRaises(ValueError):self.verify()

if __name__=="__main__":
    unittest.main()
