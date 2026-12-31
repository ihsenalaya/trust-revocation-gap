"""In-memory checks only. These are never campaign results."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import probe as P
import test_neuvector as T


class TestProbe(unittest.TestCase):
    def setUp(self):
        self.api=T.NoNetwork()
        self.snap,nodes,cluster,images,now=T.daemon_fixture()
        cfg,sign=T.fixture()
        run="nv32h-01-2"
        cfg.update(ClusterUID=cluster,JournalName=run,JournalNamespace=T.P,Workload="target")
        self.proof=sign(now-T.S,1,"grant")
        self.pod,self.refs=T.pod_and_refs("pod-a")
        self.refs["assessment"]["metadata"]["name"]="assessment"
        self.refs["assessment"]["spec"]["workload"]["name"]="target"
        self.refs["deployment"]["metadata"]["name"]="target"
        self.refs["replicaset"]["metadata"]["ownerReferences"][0]["name"]="target"
        self.pod["metadata"]["labels"]["trg31.io/target"]="target"
        for key in ("deployment","replicaset"):
            self.refs[key]["spec"]["selector"]["matchLabels"]["trg31.io/target"]="target"
        self.pod["metadata"]["labels"]["trg32.io/trial"]=run
        def observe(intent,uid):
            self.assertEqual((intent,uid),("grant","pod-a"))
            return self.pod,self.proof,self.refs
        self.args=(run,cfg,"pod-a",observe,lambda:self.snap,nodes,images)
        p=patch.object(P.time,"time_ns",return_value=now)
        p.start()
        self.addCleanup(p.stop)

    def test_reads_only(self):
        out=P.check(*self.args,self.api.call)
        self.assertEqual([x[1] for x in self.api.calls],["read","read","config"])
        self.assertEqual(out["http_gets"],3)
        self.assertFalse(out["write_checked"] or out["effect_checked"] or out["isolation_checked"])
        self.assertNotIn("pod-a",str(out))

    def test_other_journal(self):
        self.args[1]["JournalName"]="nv32h-08-2"
        with self.assertRaisesRegex(ValueError,"scope"):P.check(*self.args,self.api.call)
        self.assertFalse(self.api.calls)

    def test_foreign_pod(self):
        self.pod["metadata"]["ownerReferences"][0]["uid"]="other"
        with self.assertRaises(ValueError):P.check(*self.args,self.api.call)
        self.assertFalse(self.api.calls)

    def test_already_blocked(self):
        self.api.blocked.add("b"*64)
        with self.assertRaises(ValueError):P.check(*self.args,self.api.call)
        self.assertTrue(all(x[1] in ("read","config") for x in self.api.calls))

    def test_replaced_grant(self):
        def changed(endpoint,op):
            if op=="config":self.proof["journal_rv"]="new-version"
            return self.api.call(endpoint,op)
        with self.assertRaisesRegex(ValueError,"identity_or_grant_changed"):
            P.check(*self.args,changed)

    def test_missing_enforcer(self):
        self.snap["enforcers"].pop()
        with self.assertRaises(ValueError):P.check(*self.args,self.api.call)
        self.assertFalse(self.api.calls)

    def test_cannot_quarantine(self):
        def incapable(endpoint,op):
            out=self.api.call(endpoint,op)
            if op=="read":out["workload"]["cap_quarantine"]=False
            return out
        with self.assertRaises(ValueError):P.check(*self.args,incapable)
        self.assertEqual(len(self.api.calls),2)


if __name__=="__main__":
    unittest.main()
