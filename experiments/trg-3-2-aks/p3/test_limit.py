import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent.resolve()))
import limit


class Records:
    def __init__(self, end, failed=False):
        self.end = end
        self.failed = failed

    def verify(self, *args):
        return dict(scientific_replay=True, verified_backup=True, rank=13, result_sha256="fixture",
                    final_channel_applied=2-int(self.failed), size=2, convergence_complete=not self.failed,
                    convergence_ns=48_000_000_000)

    def lines(self, files, name):
        if name == "transport.jsonl":
            return []
        rows = [dict(kind="revoke",data=dict(name=n,signed=dict(statement=dict(issued_at=t))))
                for n,t in [("a",1_000_000_000),("b",2_000_000_000)]]
        final = {k:{"trg31-decision-"+k:dict(data=dict(state="REVOKED", operational=(
                   "failed" if self.failed and k=="b" else "applied")))} for k in ("a","b")}
        return rows+[dict(kind="channels", start=[0,self.end-1000],end=[0,self.end],data=final)]

    def tag(self,*args):
        return "example/"

    def _backup(self,*args):
        return [None]*6

    def utc(self,t):
        return t


class Bound(unittest.TestCase):
    def test_exact(self):
        self.assertTrue(limit.timing(Records(60_995_000_000),{},{},"x")["both_by_60_proven"])

    def test_late_one(self):
        r=limit.timing(Records(60_995_000_001),{},{},"x")
        self.assertFalse(r["both_by_60_proven"])
        self.assertEqual(r["channel_confirmed_by_60"],1)

    def test_failed(self):
        r=limit.timing(Records(60_995_000_000,True),{},{},"x")
        self.assertFalse(r["both_by_60_proven"])
        self.assertEqual(r["channel_confirmed_by_60"],1)


if __name__=="__main__":
    unittest.main()
