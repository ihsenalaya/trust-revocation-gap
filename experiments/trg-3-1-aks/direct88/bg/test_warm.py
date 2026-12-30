"""Synthetic fixtures only. No sockets or Kubernetes calls."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_bg as t
import warm
import prepare as p


def fixture():
    a=copy.deepcopy(t.ARGS)
    a.run=warm.BASE
    with patch.object(t,"ARGS",a):
        d=t.fixture()
        pair=t.servers()
    for v in pair:
        st=v["status"]["containerStatuses"][0]
        v["metadata"]["resourceVersion"]="fixture"
        st.update(containerID="containerd://"+st["containerID"],name="probe",imageID=a.registry+p.PIN)
    links=p.bind(a,pair)
    clients=warm.clients(a,pair)["items"]
    for i,(k,v) in enumerate(zip(warm.CLIENTS,clients)):
        d[k][0].update(binding=links["binding"],archive_run=warm.ARCHIVE,wait_ns=warm.WAIT_NS)
        for event in d[k][1:]:
            for field in ("mono","start","end"):
                if field in event:
                    event[field]+=warm.WAIT_NS
        v["spec"]["nodeName"]=v["spec"]["nodeSelector"]["kubernetes.io/hostname"]
        v["metadata"].update(uid=k,resourceVersion="a")
        v["status"]=dict(phase="Succeeded",podIP="10.0.0."+str(i+3),containerStatuses=[dict(name="probe",
            restartCount=0,imageID=a.registry+p.PIN,containerID="containerd://"+k,state=dict(terminated=dict(exitCode=0)))])
    d["accounts"]=[r for r in p.fence(a) if r["kind"]=="ServiceAccount"]
    for v in d["accounts"]:
        v["metadata"]["uid"]="sa-"+v["metadata"]["namespace"]
    d["pods"]=pair+clients
    return a,d


class Warm(unittest.TestCase):
    def test_exact_delay(self):
        a,d=fixture()
        original=copy.deepcopy(d)
        result=warm.verify(a,d,True)
        self.assertEqual(d,original)
        self.assertEqual(result["control"],"PASS")
        self.assertEqual(result["identity"],"MATCH")
        self.assertEqual(result["observed_wait_ns"],dict.fromkeys(warm.CLIENTS,15000000000))
        self.assertFalse(result["historical_approved"])

    def test_delay_short_by_one_ns(self):
        a,d=fixture()
        d["blue"][1]["start"]-=1
        self.assertEqual(warm.verify(a,d,True)["control"],"INCONCLUSIVE")

    def test_first_cycle_required(self):
        for action in (lambda d:d["green"].pop(1),lambda d:d["witness"][1].update(observed="timeout"),
                       lambda d:d["blue"][0].update(archive_run=warm.BASE),lambda d:d.pop("policies"),
                       lambda d:d["pods"][2]["spec"]["containers"][0]["command"].__setitem__(-1,warm.WIRE),
                       lambda d:d["pods"][3]["status"].update(phase="Failed")):
            a,d=fixture()
            action(d)
            self.assertEqual(warm.verify(a,d,True)["control"],"INCONCLUSIVE")

    def test_forbidden_success_is_retained(self):
        a,d=fixture()
        d["blue"][4].update(observed="connected")
        d.pop("accounts")
        self.assertEqual(warm.verify(a,d,True)["control"],"FAIL")


if __name__=="__main__":
    unittest.main()
