from unittest import TestCase,mock
from src import runner,lab,p3_follow,status_join
def obs(t,items=None,state="OK"):
    return dict(result=items or [],start=dict(mono_ns=t),end=dict(mono_ns=t+1),
                event_id="e"+str(t),returncode=0,status=state)
def start(a,prev=None):
    return dict(campaign=lab.C,plan={"id":"p3-05-40-8"},stage="main",lane="kindnet",trial="p3-05-40-8",
                attempt=a,retry_of=prev,namespace="trg-0123456789ab",tag="start",protocol="p")
class Restart(TestCase):
    def test_interruption_and_recovery(self):
        a=start("a")
        self.assertEqual(runner.validate([a]),({},[a]))
        b=start("b","a")
        with self.assertRaises(RuntimeError):runner.validate([a,b])
        with mock.patch.object(lab,"identity"),mock.patch.object(lab,"preflight"),mock.patch.object(lab,"log") as log,mock.patch.object(runner,"journal",return_value=[]):
            runner.recover([a]);self.assertEqual(log.call_args.kwargs["status"],"invalid")
        end=dict(a,tag="end",status="invalid")
        self.assertEqual(runner.validate([a,end,b])[1],[b])
        with self.assertRaises(RuntimeError):runner.validate([a,end,start("b")])
    def test_duplicate_attempt(self):
        a=start("a")
        with self.assertRaises(RuntimeError):runner.validate([a,a])
        with self.assertRaises(RuntimeError):runner.validate([a,dict(a,tag="end",status="ok",protocol="other")])
        for status in ("failed","censored","ok"):
            with self.assertRaises(RuntimeError):runner.validate([a,dict(a,tag="end",status=status),start("b","a")])
    def test_p2_permission_restricted(self):
        with mock.patch.object(lab,"LANE","kindnet"):
            self.assertFalse(any("networkpolicies" in r["resources"] for r in lab.resources("trg-example")[3]["rules"]))
        with mock.patch.object(lab,"LANE","p2"):
            self.assertEqual(lab.resources("trg-example")[3]["rules"][-1]["verbs"],["create"])
class Follow(TestCase):
    def test_end_too_short_and_closing_record(self):
        w=p3_follow.Window()
        for i in range(13):self.assertFalse(w.observe(obs(i*250000000),True,1))
        self.assertTrue(w.observe(obs(3250000000),True,1))
        self.assertEqual(w.closing,"e3250000000")
    def test_late_replacement(self):
        w=p3_follow.Window()
        for i in range(13):w.observe(obs(i*250000000),True,1)
        self.assertFalse(w.observe(obs(3250000000,["new_uid"]),False,1))
        self.assertIsNone(w.origin)
    def test_unavailable_or_gap(self):
        for fault in (None,obs(1000000000,state="UNKNOWN"),obs(2000000000)):
            w=p3_follow.Window()
            w.observe(obs(0),True,0)
            self.assertFalse(w.observe(fault,True,0))
            self.assertEqual(w.resets,1)
            self.assertFalse(w.observe(obs(3250000000),True,1))
class Status(TestCase):
    def test_conflict_retry_and_fallback(self):
        def pair(r,failed):
            item=dict(uid="id",name="n",state="REVOKED",action="evict",reconcile_id=r,resource_version="1")
            return [dict(item,phase="request",mono_ns=1),dict(item,phase="response",mono_ns=9,failed=failed,resource_version="1" if failed else "2")]
        h=dict(method="PUT",path="/apis/x/namespaces/n/artifacttrustassessments/n/status",reconcile_id="a",code=409,failed=False,start_clock_mono_ns=2,headers_clock_mono_ns=8)
        valid=dict(h,code=200,reconcile_id="b")
        result=status_join.join(pair("a",True)+pair("b",False),[h,valid])
        self.assertEqual([x["evidence"]for x in result],["conflict","attributed"])
        self.assertEqual(result[1]["retry_after_conflict"],"a")
        for calls in ([],[h],[valid,valid],[dict(valid,code=500)]):
            self.assertEqual(status_join.join(pair("b",False),calls)[0]["evidence"],"GET_bounds_required")
        mismatch=pair("a",True)
        mismatch[1]["uid"]="other"
        with self.assertRaises(ValueError):status_join.join(mismatch,[h])
