"""Pure tests for the handoff, its scope and timing. No network calls."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import handoff, relay, timing

class Handoff(unittest.TestCase):
    def test_bracket(self):
        journal=dict(metadata=dict(uid="id",resourceVersion="4"),
                     data=dict(record=json.dumps(dict(State="REVOKED",Generation=7))))
        chan=dict(data=dict(state="REVOKED",generation="7",operational="pending"))
        for last,oper,valid in ((journal,"pending",True),(journal,"applied",False),
            (dict(journal,metadata=dict(uid="id",resourceVersion="5")),"pending",False)):
            q=iter([journal,journal,chan,last])
            seen=[]
            def get(ns,name):
                seen.append(name)
                return next(q)
            out=handoff.read_cycle(get,"trial","id","REVOKED",oper)
            self.assertEqual(bool(out),valid)
            self.assertEqual(seen,["trial","trg31-anchor","trg31-decision","trial"])
        with self.assertRaises(ValueError):
            handoff.read_cycle(lambda ns,name:journal,"trial","foreign","REVOKED","pending")

    def test_clock_and_gate(self):
        e=timing.EPS
        t=6_000_000_000
        ev=dict(state="REVOKED",generation=2,utc_ns=t,mono_before_ns=t-1,mono_after_ns=t+1)
        events=[ev,dict(state="TRUSTED")]
        control=[dict(event="trg32_verified",digest="d",sample=[t-55,t-54,t-53]),
                 dict(event="trg32_journal_commit",generation=2,pre=[t+10,t+11,t+12],post=[t+13,t+14,t+15],
                      data=dict(record=json.dumps(dict(Digest="d",State="REVOKED",Generation=2))))]
        files={"start.json":b"0","revoked.json":b"5000100000","control.log":"\n".join(map(json.dumps,control)).encode()}
        rows=[dict(flow="target",seq=i,status="TIMEOUT",start=[i*250_000_000]*2) for i in range(320)]
        for delay,expected in ((900_000_000,True),(1_000_000_000,None),(1_300_000_000,False)):
            logs={"target":[dict(event="apply",generation=2,state="REVOKED",received_ns=t+300,
                    active_lo_ns=t+delay-1,active_hi_ns=t+delay,
                    utc_ns=t+delay+10,lo_ns=t+delay+10,hi_ns=t+delay+10)]}
            summary=dict(counted=False,post_decision_n=235,post_decision_ok=0,
                         activation_lo_from_decision_ns=delay-1-2*e,
                         activation_hi_from_decision_ns=delay+2*e)
            report=timing.intervals(files,events,rows,logs,summary)
            self.assertIs(report["under_one_second"],expected)
            self.assertEqual(report["decision_from_detection_ns"],[52,56])
            self.assertIsNone(report["last_success_from_decision_ns"])
            summary["post_decision_n"]-=1
            with self.assertRaises(ValueError):
                timing.intervals(files,events,rows,logs,summary)

if __name__=="__main__":unittest.main()

