"""Tests hors données. Aucun accès au cluster."""
import runpy
import unittest
from pathlib import Path
base=Path(__file__).parent
r=runpy.run_path(str(base/"rejouer.py"))
e=runpy.run_path(str(base/"extraire.py"))

class Test(unittest.TestCase):
    def test_overlap(self):
        self.assertEqual(e["union_ns"]([(9,14),(0,10),(12,14),(14,15),(21,24)]),18)
        with self.assertRaises(ValueError):
            e["union_ns"]([(0,-1)])
    def test_order(self):
        self.assertEqual(r["interval"](list(range(9)))["low"],1)
        self.assertEqual(r["interval"](list(range(9)))["high"],7)
        self.assertNotIn("low",r["interval"]([1]*5))
    def test_subgroups(self):
        a=dict(block=2,size=80,workers=1,version="1.0")
        b=dict(a,workers=8,version="1.1")
        self.assertEqual(r["contrast"]([a,b],80),[])
        self.assertEqual(r["contrast"]([a],80),[])
    def test_pin(self):
        r["pinned"](base/"mesures.csv",r["MEAS"])
        with self.assertRaises(ValueError):
            r["pinned"](base/"mesures.csv","bad")
    def test_coherence(self):
        records=r["read"]((base/"mesures.csv").read_bytes())
        self.assertEqual(len(records),164)
        for a in records:
            self.assertEqual(int(a["early10"])-int(a["c10"]),int(a["revised_after10"]))
            self.assertLessEqual(float(a["first_s"]),float(a["first_all_s"]))
            self.assertLessEqual(float(a["first_all_s"]),float(a["last_s"]))
            self.assertLessEqual(float(a["api_busy"]),float(a["window"])+.1)
            if a["version"]=="2.2":
                self.assertLessEqual(float(a["pre_wire_overlap"]),float(a["pre_busy"])+1e-8)
                self.assertLessEqual(float(a["pre_wire_overlap"]),float(a["wire_busy"])+1e-8)

if __name__=="__main__":
    unittest.main()

