import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import decision as d


class Isolation(unittest.TestCase):
    def test_pinned_inventory(self):
        o=d.review(None)
        self.assertIn("no_live_endpoint",o["gaps"])
        self.assertIn("node_selector_not_observed",o["gaps"])
        self.assertEqual(o["pilot_disposition"],"NOT_RUN")
        self.assertFalse(o["historical_approved"])

    def test_partial(self):
        row=d.read(d.CURRENT.read_bytes())
        row["cnp"]="UNKNOWN"
        row["ccnp"]="PRESENT"
        self.assertIn("additional_or_unknown_cilium_rules",d.assess(row)["gaps"])
        row["endpointObservations"]=False
        with self.assertRaises(ValueError):d.assess(row)

    def test_no_inferred_authorization(self):
        obj=d.read(d.CURRENT.read_bytes())
        obj.update(imds=True,disposable=True,endpointObservations=3)
        w=dict(linux=True,amd64=True,ready=True,selector=True)
        example=dict(schema="trg.bg.nodes/1",utc="2026-01-01T00:00:00Z",scope_checked=True,unchanged=True,workers=[w,w])
        out=d.assess(obj,d.snapshot(json.dumps(example).encode()))
        self.assertEqual(out["worker_view"]["ready_matching_workers"],2)
        self.assertFalse(out["historical_approved"])
        self.assertEqual(out["public_access"],"INCONCLUSIVE")
        w["selector"]=False
        o=d.assess(obj,d.snapshot(json.dumps(example).encode()))
        self.assertIn("two_matching_workers_not_demonstrated",o["gaps"])
        example["unchanged"]=False
        with self.assertRaises(ValueError):d.snapshot(json.dumps(example).encode())

    def test_duplicate(self):
        with self.assertRaises(ValueError):d.read(b'{"imds":true,"imds":false}')


if __name__=="__main__":unittest.main()
