"""State-machine and replay regression checks, disjoint from acquired trials."""
import json,sys,subprocess,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import render,replay as V

class Tests(unittest.TestCase):
    def setUp(self):
        self.applies=[dict(active_lo_ns=10,active_hi_ns=20,booking_boot_ns=5,generation=1,deadline_boot_ns=500,state="TRUSTED"),
                      dict(active_lo_ns=110,active_hi_ns=120,booking_boot_ns=105,generation=2,deadline_boot_ns=105,state="REVOKED"),
                      dict(active_lo_ns=210,active_hi_ns=220,booking_boot_ns=205,generation=3,deadline_boot_ns=500,state="TRUSTED")]
        self.f={"out_keep":("target","witness")}
        self.tx=dict(event="probe",flow="out_keep",seq=3,sent_ns=140,start_ns=139,end_ns=200,scheduled_ns=136,status="timeout",
                     deadline_ns=V.TIMEOUT+136,source_epoch=0,sent_boot_ns=140)
        self.rx=dict(event="rx",flow="out_keep",seq=3,sent_ns=140,rx_ns=251,decision_ns=255,decision_boot_ns=255,
                     lo_ns=256,result="stale",reason="source_epoch",deadline_ns=V.TIMEOUT+136,source_epoch=0)
        self.logs={"target":[self.tx],"witness":[self.rx]}

    def test_inactive_sender(self):
        a=V.verify_application(self.logs,self.f,self.applies)
        self.assertEqual(a["out_keep"]["unexpected_accept"],0)
        summary=V.aggregate(self.logs,self.f,self.applies)["out_keep"]["written_during_denial"]
        self.assertEqual([summary[x] for x in ("received","accepted","success")],[1,0,0])

    def test_adverse_outcome_is_not_discarded(self):
        self.rx.update(result="accepted",reason="fresh")
        a=V.verify_application(self.logs,self.f,self.applies)
        self.assertEqual(a["out_keep"]["unexpected_accept"],1)
        summary=V.aggregate(self.logs,self.f,self.applies)["out_keep"]["written_during_denial"]
        self.assertEqual([summary[x] for x in ("received","accepted","success")],[1,1,0])

    def test_tampering(self):
        for k in ("sent_ns","deadline_ns","source_epoch"):
            self.rx[k]+=1
            self.assertRaises(ValueError,V.verify_application,self.logs,self.f,self.applies)
            self.rx[k]-=1
        self.tx.update(source_epoch=1)
        self.rx.update(source_epoch=1)
        self.assertRaises(ValueError,V.verify_application,self.logs,self.f,self.applies)

    def test_boundary(self):
        self.assertRaises(ValueError,V.authorization,self.applies,118,118)
        self.assertFalse(V.authorization(self.applies,121,121)[1])
        self.assertTrue(V.authorization(self.applies,221,221)[1])
        self.assertFalse(V.authorization(self.applies,500,500)[1])

    def test_render(self):
        for area in ("a","u"):
            files=render.emit("trg32-fresh-"+area+"-01","aks-lab","demo.azurecr.io","sha256:"+"f"*64)
            doc=json.loads(files["pilot.json"])
            self.assertEqual(doc["ns"],"trg31-hc-"+area)
            self.assertEqual(doc["sys"],"trg31-hc-"+("u" if area=="a" else "a"))
            self.assertIn("/trg/d32-fresh@",doc["leaf"])
            self.assertTrue(doc["controlImage"].endswith(V.module(False).CONTROL))
            for script in ("run.sh","cleanup.sh"):
                self.assertNotIn("trg32-link-",files[script])
                subprocess.run(["bash","-n"],input=files[script],text=True,check=True)
        self.assertRaises(ValueError,render.emit,"trg32-link-u-01","aks-lab","demo.azurecr.io","sha256:"+"f"*64)

if __name__=="__main__":unittest.main()
