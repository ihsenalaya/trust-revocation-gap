"""Static and synthetic scope checks. No sockets or cluster calls."""
from pathlib import Path
import copy
import sys
import unittest
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parent))
import scope_review as sr
import prepare as p


def fixture():
    rows=[r for r in p.fence(SimpleNamespace(run=sr.RUN))
          if r["kind"]=="NetworkPolicy" and r["metadata"]["namespace"]==p.LAB]
    for i,r in enumerate(rows):
        r["metadata"].update(uid="n"+str(i),resourceVersion="a")
    out=dict(run=sr.RUN,lab=rows,cnp="EMPTY",ccnp="EMPTY",subjects={})
    for i,role in enumerate(sr.ROLES):
        name="bg-"+role
        pm=dict(name=name,namespace=p.LAB,uid="p-"+role,resourceVersion="abc",
                labels={p.RUN:sr.RUN,p.ROLE:role if role!="sink" else "backend",p.MARK:role})
        ip="10.0.0."+str(i+1)
        host="10.0.1."+str(1+int(role=="green"))
        pod=dict(kind="Pod",apiVersion="v1",metadata=pm,
            spec=dict(nodeName="aks-test",images=["trg31example.azurecr.io"+p.PIN],hostNetwork=False,
                      serviceAccountName=p.SA,automountServiceAccountToken=False),
            status=dict(phase="Running",podIP=ip,podIPs=[dict(ip=ip)],hostIP=host))
        cm=dict(name=name,namespace=p.LAB,uid="c-"+role,resourceVersion="abc",
                ownerReferences=[dict(kind="Pod",apiVersion="v1",name=name,uid=pm["uid"])])
        policy=dict(ingress=dict(enforcing=True),egress=dict(enforcing=True,
                    allowed=[{"identity":6002,"dest-port":8080,"protocol":6}]))
        cep=dict(kind="CiliumEndpoint",apiVersion="cilium.io/v2",metadata=cm,
            status=dict(id=200+i,state="ready",identity=dict(id=6000+i),policy=policy,
                        networking=dict(node=host,addressing=[dict(ipv4=ip)])))
        out["subjects"][role]=dict(pod=pod,cep=cep)
    return out


class Scope(unittest.TestCase):
    def test_exact_intent_not_packet_proof(self):
        v=sr.reduce_scope(fixture())
        self.assertEqual(v["lab_match"],"MATCH")
        self.assertEqual(set(v["endpoint_status"].values()),{"ONLY_BACKEND_CEP"})
        self.assertFalse(v["historical_approved"])
        self.assertEqual(v["host_access"],"INCONCLUSIVE")
        self.assertEqual(v["public_access"],"INCONCLUSIVE")

    def test_no_clusterwide(self):
        d=fixture()
        d["ccnp"]=None
        v=sr.reduce_scope(d)
        self.assertIn("cluster_ccnp_unknown",v["gaps"])
        d["ccnp"]="PRESENT"
        self.assertIn("cluster_ccnp_present",sr.reduce_scope(d)["gaps"])
        self.assertEqual(sr.reduce_scope(dict(policies=d["lab"]),True)["ccnp"],"UNKNOWN")

    def test_extra_policy(self):
        d=fixture()
        d["lab"].append(copy.deepcopy(d["lab"][0]))
        self.assertEqual(sr.reduce_scope(d)["lab_match"],"UNVERIFIED")
        d=fixture()
        d["lab"][0]["spec"].update(egress=[{}])
        self.assertEqual(sr.reduce_scope(d)["lab_match"],"UNVERIFIED")

    def test_endpoint_lost(self):
        for edit in (lambda s:s.update(cep=None), lambda s:s["pod"]["metadata"].update(uid="replacement"),
                     lambda s:s["cep"]["status"].update(state="regenerating"),
                     lambda s:s["cep"]["status"].update(identity=dict(id=6002)),
                     lambda s:s["pod"]["spec"].update(hostNetwork=True),
                     lambda s:s["cep"]["status"]["networking"].update(node="10.0.1.9")):
            d=fixture()
            edit(d["subjects"]["blue"])
            self.assertIn("missing_or_ambiguous_live_binding",sr.reduce_scope(d)["gaps"])

    def test_non_enforcing_or_extra(self):
        for edit in (lambda s:s.pop("policy"),lambda s:s["policy"]["egress"].update(enforcing=False),
                     lambda s:s["policy"]["egress"]["allowed"].append(dict(identity=1)),
                     lambda s:s["policy"]["egress"].update(adding=[{}]),
                     lambda s:s["policy"]["ingress"].update(allowed=[dict(identity=1)])):
            d=fixture()
            edit(d["subjects"]["blue"]["cep"]["status"])
            v=sr.reduce_scope(d)
            self.assertIn("effective_policy_incomplete_or_additional",v["gaps"])
            self.assertFalse(v["historical_approved"])

    def test_only_read(self):
        text=(p.ROOT/"read_paths.sh").read_text()
        self.assertEqual(text.count("kubectl "),1)
        self.assertIn('get --raw="$1"',text)
        for word in ("curl ","wget "," exec "," apply "," delete "," patch "," post ","169.254.169.254"):
            self.assertNotIn(word,text)


if __name__=="__main__":
    unittest.main()
