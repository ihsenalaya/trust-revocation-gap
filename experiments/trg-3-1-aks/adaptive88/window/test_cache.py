"""Software-only checks. The synthetic rows are never emitted as observations."""
from pathlib import Path
import sys
import types
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import cache
import tails
import review


class Tests(unittest.TestCase):
    def test_duration(self):
        self.assertEqual(tails.duration([(8,9),(1,4),(1,3),(3,6)],2,9),5)
        self.assertEqual(tails.duration([(8,9),(1,4),(1,3),(3,6)],7,5),0)
        self.assertEqual(tails.duration([(8,9),(2,8)],4,7),3)

    def test_gate(self):
        h=review.reader()
        t="2026-01-01T00:00:00Z"
        due=h.utc(t)+8_750_000_000
        self.assertEqual(cache.gate(h,t,8_750_000_000,due-200,due-100),[100,200])
        self.assertEqual(cache.gate(h,t,8_750_000_000,due-100,due+100),[-100,100])
        self.assertIsNone(cache.gate(h,None,0,1,2))
        with self.assertRaises(ValueError):cache.gate(h,t,0,2,1)

    def fixture(self):
        h=types.SimpleNamespace(select_rank=lambda i:None,SLOTS={"low-1":"Low"},S=10**9,
            ATA_PREFIX="p5-r60-",lines=lambda x:x,decode=lambda x:x,bounds=lambda x:x["bounds"])
        def event(tag,t,k,**other):
            return dict(event="trg31_multi_"+tag,clock=dict(utc_ns=t,lo_ns=t,hi_ns=t),request_id=k,
                slot=0,start_ns=t,attempt=1,wait_ns=0,**other,**{"class":"Low"})
        good=dict(source_calls=1,result="ok")
        gap=350_000_000
        trace=[event("dispatch",1,"a"),event("source",3,"a",collector_id="r"),
            event("end",4,"a",due_ns=50,**good),event("dispatch",50,"b",due_ns=50),
            event("end",100,"b",source_calls=0,result="ok",due_ns=50+gap,duration_ns=50),
            event("dispatch",50+gap,"c",due_ns=50+gap),event("source",52+gap,"c",collector_id="s"),
            event("end",53+gap,"c",due_ns=100+gap,**good)]
        def call(seq,path):
            return dict(reconcile_id="rid",sequence=seq,method="PUT" if seq==3 else "GET",
                path=path,code=200,failed=False,start_clock_mono_ns=60+seq*5,headers_clock_mono_ns=63+seq*5)
        s=dict(uid="uid",name="p5-r60-low-1",reconcile_id="rid",failed=False)
        files=dict(p5=[dict(name="metrics",bounds=[8,15])],clock=dict(samples=[[1,1,1]]),
             multi_log=trace,access=[dict(route="get",request_id="r",bounds=[2,3]),
                                    dict(route="get",request_id="s",bounds=[51+gap,52+gap])],
             transport=[call(1,"/artifacttrustassessments/p5-r60-low-1"),call(2,"/deployments/p5-low-1"),
                        call(3,"/artifacttrustassessments/p5-r60-low-1/status")],
             status=[dict(s,phase="request",mono_ns=70,resource_version="old"),
                     dict(s,phase="response",mono_ns=90,resource_version="new")])
        arm=dict(arm="A88B",uid="fixture",archive_sha256="fixture",
                 multi=dict(timing=dict(periods_ns={"Low":9*h.S},tau_ns=9*h.S),dispatches_in_window=2))
        return h,files,{"rank":60},arm

    def test_branch_in_non_late_gap(self):
        row,=cache.audit(*self.fixture())["no_get"]
        self.assertTrue(row["window_change_witness"] and row["straddles_origin"])
        self.assertFalse(row["above_tau"])
        self.assertIsNone(row["remaining_ns"])

    def test_wrong_version_or_unlinked(self):
        for fault in ("version","object","unsaved","api"):
            h,f,p,a=self.fixture()
            if fault=="version":a["arm"]="A88"
            if fault=="object":f["status"][1]["uid"]="other"
            if fault=="unsaved":f["status"][1]["resource_version"]="old"
            if fault=="api":f["transport"][0]["failed"]=True
            self.assertEqual(cache.audit(h,f,p,a)["window_change_witness72"],0)

    def test_missing_dispatch(self):
        h,f,p,a=self.fixture()
        a["multi"]["dispatches_in_window"]+=1
        with self.assertRaises(ValueError):cache.audit(h,f,p,a)


if __name__=="__main__":
    unittest.main()
