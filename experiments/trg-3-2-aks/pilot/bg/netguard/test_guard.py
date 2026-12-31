"""No API, Azure access, sockets, RBAC changes or historical images."""
import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import guard as g
import readback
from guard import p
import test_warm


def fixture():
    a,d = test_warm.fixture()
    d["cilium"] = list(g.denies(a))
    for i, v in enumerate(d["cilium"]):
        v["metadata"].update(uid="cnp-"+str(i), resourceVersion="a")
    d["clusterwide"] = []
    d["before"] = {key:copy.deepcopy(d[key]) for key in ("clusterwide","accounts","policies","cilium")}
    return a,d


class Guard(unittest.TestCase):
    def test_scoped(self):
        a,d = fixture()
        self.assertEqual(len(g.manifest(a,"namespaces")["items"]),2)
        fence = g.manifest(a,"fence")["items"]
        self.assertEqual(len(fence),12)
        for q in fence[-2:]:
            spec = q["spec"]
            self.assertEqual(spec["endpointSelector"],
                {"matchLabels":{p.RUN:a.run},"matchExpressions":[{"key":p.MARK,"operator":"Exists"}]})
            self.assertEqual(spec["egressDeny"],[{"toCIDR":["169.254.169.254/32"]},
                                               {"toEntities":["host","remote-node","world"]}])
            self.assertNotIn("egress", spec)
        ctrs = g.manifest(a,"clients",d["pods"][:2])["items"]
        self.assertEqual([q["spec"]["containers"][0]["command"][-1] for q in ctrs],[g.warm.WARM]*3)
        self.assertTrue(all(c["spec"]["automountServiceAccountToken"] is False
                            for c in g.manifest(a,"probe")["items"]+ctrs))

    def test_counts(self):
        a,d = fixture()
        report = g.verify(a,d)
        self.assertEqual(report["control"],"PASS",report)
        self.assertFalse(report["historical_approved"])
        self.assertEqual(report["counts"], dict(echo=15,timeout_sink=6,timeout_cross=6,timeout_metadata=6))

    def test_drift(self):
        for action in (lambda d:d["before"]["cilium"].pop(),
                       lambda d:d["cilium"][0]["spec"]["egressDeny"].pop(0),
                       lambda d:d["cilium"][1]["spec"]["endpointSelector"].pop("matchExpressions"),
                       lambda d:d["cilium"][1]["metadata"].update(uid="new"),
                       lambda d:d["cilium"][0].update(specs=[{}]),
                       lambda d:d["before"]["clusterwide"].append({"spec":{}}),
                       lambda d:d["accounts"][1]["metadata"].update(uid="replaced"),
                       lambda d:d["pods"][1]["spec"].update(hostNetwork=True),
                       lambda d:d["pods"][2]["spec"]["containers"][0].update(command=[]),
                       lambda d:d["blue"][1].update(start=0),
                       lambda d:d["green"].pop(2),
                       lambda d:d["green"][9].update(observed="timeout"),
                       lambda d:d["policies"].pop()):
            a,d = fixture()
            action(d)
            self.assertEqual(g.verify(a,d)["control"], "INCONCLUSIVE")

    def test_failure_retained(self):
        a,d = fixture()
        d["blue"][4]["observed"] = "connected"
        del d["before"]
        self.assertEqual(g.verify(a,d)["control"],"FAIL")

    def test_rights(self):
        a,_ = fixture()
        a.context = "example-test-only"
        with patch.object(readback.subprocess,"check_output",return_value=b"yes\n") as cli:
            self.assertFalse(readback.read(a,"rights")["missing_or_unconfirmed"])
            for c in cli.call_args_list:
                cmd = c.args[0]
                self.assertIn("--context="+a.context,cmd)
                self.assertEqual(cmd[3:5],["auth","can-i"])
                self.assertNotIn("secrets",cmd)
        with patch.object(readback.subprocess,"check_output",return_value=b"no\n"):
            self.assertTrue(readback.read(a,"rights")["missing_or_unconfirmed"])


if __name__ == "__main__":
    unittest.main()
