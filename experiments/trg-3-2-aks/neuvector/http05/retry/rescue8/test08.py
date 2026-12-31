"""Offline guards for the two replacement slots. No cloud requests or capture writes."""
import argparse, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import match08 as r

class Locked(unittest.TestCase):
    def test_scope_and_copies(self):
        a=r.Lineage(r.certificate())
        first,second=[a.link(k) for k in a.runs]
        self.assertEqual(first["retry_of"],r.ARCHIVE)
        self.assertIsNone(second["retry_of"])
        self.assertEqual(first["eligibility_sha256"],second["eligibility_sha256"])
        for bad in [r.INCIDENT,"nv32h-08-1-h5","nv32h-07-1-h5r","nv32h-08-3-h5r"]:
            with self.assertRaises(ValueError):a.link(bad)
        for k in (0,1,7,9,8.0):
            with self.assertRaises(ValueError):r.runs(k)
        for row in ("incident","parents"):
            for i in range(4):
                bad=r.certificate()
                (bad[row] if row=="incident" else bad[row][1])[i]="invalid"
                with self.assertRaises(ValueError):r.Lineage(bad)

    def test_no_other_rank(self):
        m=r.module()
        for k in (1,2,7):
            with self.assertRaises(ValueError):m.G.runs(k)
        with self.assertRaises(ValueError):
            m.G.obtain(argparse.Namespace(pair=7))

    def test_exact_edition(self):
        if not tools:self.skipTest("H5R named tools not supplied")
        m=r.module()
        link=r.Lineage(r.certificate())
        pins=m.pinset()
        loader=m.launcher(link,pins)
        script,arm=loader.script(tools)
        self.assertEqual(r.sha(script.encode()),r.SCRIPT)
        self.assertEqual(script.count('limit=$(( $(utcus)+8500000 ))'),1)
        self.assertEqual(script.count(' > "$run/lineage.json"'),2)
        self.assertIn("nv32h-08-1-h5r|nv32h-08-2-h5r) : ;; *) exit 4 ;;",script)
        for name in link.runs:
            self.assertIn(r.E.pack(link.link(name)).decode().strip(),script)
            case=arm.project(name,['aks-node1','aks-node2'],'trg31.azurecr.io',pins.HTTP,
                             'comparison','nv32h-h5r')
            self.assertEqual(case['position']['id'],name)
            self.assertTrue(case['leaf'].endswith('@'+pins.HTTP))
            self.assertTrue(case['controlImage'].endswith('@'+pins.CONTROL))
        pins.SCRIPT=r.SCRIPT
        reader=m.reviewer(loader,pins)
        p,x=reader.load(tools)
        self.assertIs(p,x.P)
        self.assertEqual(reader.H.names(8),('h5r-08.csv','h5r-08-delays.csv'))
        self.assertIn('eligibility_sha256',reader.H.EXTRA)

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--tools",type=Path)
    tools=cli.parse_args().tools
    unittest.main(argv=[sys.argv[0]])
