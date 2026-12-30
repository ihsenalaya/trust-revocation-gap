"""Only synthetic service references. No network operations."""
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import network_review as nr
import prepare as p

RUN="unit-bg"


def fixture():
    items=[]
    for i,k in enumerate(("blue","green")):
        ip="10.0.0."+str(i+1)
        items.append(dict(kind="Service",metadata=dict(name=k,namespace=p.LAB,uid="u"+k,resourceVersion="a",
            labels={p.RUN:RUN}),spec=dict(type="ClusterIP",selector={p.RUN:RUN,p.ROLE:k},clusterIP=ip,clusterIPs=[ip],
            ipFamilies=["IPv4"],ports=[dict(port=443,targetPort=443,protocol="TCP")])))
    return dict(api_destinations=["10.0.1.1"],webhook_sources=["10.0.1.2"],services=items)


class Net(unittest.TestCase):
    def test_scoped(self):
        result=nr.review(RUN,fixture())
        self.assertFalse(result["deployment_authorized"])
        self.assertEqual(len(result["policies_for_review"]),7)
        for pol in result["policies_for_review"]:
            self.assertEqual(pol["spec"]["podSelector"]["matchLabels"][p.RUN],RUN)
            for direction in ("ingress","egress"):
                for clause in pol["spec"][direction]:
                    for peer in clause.get("to",clause.get("from")):
                        if "ipBlock" in peer:
                            self.assertTrue(peer["ipBlock"]["cidr"].endswith("/32"))
                        else:
                            self.assertEqual(peer["podSelector"]["matchLabels"][p.RUN],RUN)
                            self.assertIn(peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],(p.LAB,p.SYS))

    def test_reject_wildcards(self):
        for value in ([],["0.0.0.0/0"],["169.254.169.254"],["::1"],["127.0.0.1"],["10.0.0.1"]):
            d=fixture()
            d["api_destinations"]=value
            with self.assertRaises(ValueError):
                nr.review(RUN,d)

    def test_reject_drift(self):
        for field,value in (("selector",{}),("type","NodePort"),("externalIPs",["10.0.1.3"])):
            d=fixture()
            d["services"][0]["spec"][field]=value
            with self.assertRaises(ValueError):
                nr.review(RUN,d)


if __name__=="__main__":
    unittest.main()
