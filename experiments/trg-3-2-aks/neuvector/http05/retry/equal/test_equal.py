"""Offline guards. No network, no workload and no result files."""
import argparse,sys,unittest,json,tempfile,subprocess
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import match as M
from match import G,S,sha,F

class Equal(unittest.TestCase):
    def setUp(self):
        self.b=G.Lineage(G.certify(2,G.TWO))

    def test_denials(self):
        for run in ("nv32h-02-1-h5","nv32h-02-2-h5r","nv32h-03-1-h5m","nv32h-02-1-h5q"):
            with self.assertRaises(ValueError):self.b.link(run)
        for k in (0,1,9,2.0):
            with self.assertRaises(ValueError):G.runs(k)
        for rows in (G.TWO[1:],list(reversed(G.TWO)),[G.TWO[0],G.TWO[1],G.TWO[1]]):
            with self.assertRaises(ValueError):G.certify(2,rows)

    def test_two_valid_unmatched(self):
        a,b=[self.b.link(k) for k in self.b.runs]
        self.assertIsNone(a["retry_of"])
        self.assertIsNone(b["retry_of"])
        self.assertEqual(a["eligibility_sha256"],b["eligibility_sha256"])
        self.assertNotEqual(a["source_sha256"],b["source_sha256"])
        self.assertEqual(b["source_run"],"nv32h-02-2-h5r")

    def test_optional_positions(self):
        for n in range(3,9):
            x,y=G.runs(n)
            a=(x[:-1],"verified","1"*64,"2"*64)
            b=(y[:-1],"verified","3"*64,"4"*64)
            for pair in ([a],[a,b],[b],[],[a,(y[:-1],"unknown",*b[2:])]):
                with self.assertRaises(ValueError):G.certify(n,pair)
            first=G.Lineage(G.certify(n,[(a[0],"invalid_offset",*a[2:])]))
            second=G.Lineage(G.certify(n,[a,(b[0],"invalid_offset",*b[2:])]))
            self.assertEqual(first.link(x)["retry_of"],a[2])
            self.assertIsNone(first.link(y)["retry_of"])
            self.assertEqual(second.link(y)["retry_of"],b[2])
            self.assertIsNone(second.link(x)["retry_of"])

    def test_plan(self):
        self.assertEqual(S.C.PLAN,S.C.B.plan("-h5m"))
        self.assertEqual(S.C.PLAN.replace(b"-h5m",b"-h5"),S.C.B.plan("-h5"))
        self.assertEqual(S.C.PLAN.replace(b"-h5m",b"-h5r"),S.C.B.plan("-h5r"))
        self.assertEqual(len(json.loads(S.C.PLAN)["positions"]),16)

    def test_sealed_parents(self):
        if not opt.original:self.skipTest("local archives omitted")
        opt.pair=2
        self.assertEqual(G.obtain(opt).cert,self.b.cert)
        with tempfile.TemporaryDirectory(dir=HERE) as folder:
            inputs=argparse.Namespace(**dict(vars(opt),captures=Path(folder)))
            with self.assertRaises(ValueError):G.obtain(inputs)

    def test_tools(self):
        if not opt.tools:self.skipTest("toolset omitted")
        files=S.M.files(opt.root,F.HTTP,F.CONTROL)
        self.assertEqual(sha(files["SHA256SUMS"]),F.TOOLS)
        self.assertEqual(sha(files["comparison/"+S.E.L+"pair.py"]),F.PAIR)
        pins=M.pinset()
        l=M.launcher(self.b,pins)
        script,arm=l.script(opt.tools)
        pins.SCRIPT=sha(script.encode())
        self.assertIn("nv32h-02-1-h5m|nv32h-02-2-h5m) : ;; *) exit 4 ;;",script)
        self.assertEqual(script.count(' > "$run/lineage.json"'),2)
        for run in self.b.runs:
            self.assertIn(S.E.pack(self.b.link(run)).decode().strip(),script)
            doc=arm.project(run,['aks-node1','aks-node2'],'trg31.azurecr.io',F.HTTP,'comparison','nv32h-h5m')
            self.assertEqual(doc["position"]["id"],run)
            self.assertEqual(doc["leaf"],"trg31.azurecr.io/trg/nv32-http@"+F.HTTP)
        t=M.reviewer(l,pins)
        p,x=t.load(opt.tools)
        self.assertIs(p,x.P)
        self.assertEqual(p.H.plan(),json.loads(S.C.PLAN))
        self.assertEqual(t.H.names(2),("h5m-02.csv","h5m-02-delays.csv"))
        self.assertIn("eligibility_sha256",t.H.EXTRA)
        self.assertEqual(p.A.Bridge(self.b.runs[0],{},"aks-node2",None,None,None).actions,("withdraw","restore"))
        for foreign in (self.b.runs[1],self.b.runs[0][:-1],self.b.runs[0]+"q"):
            with self.assertRaises(ValueError):p.A.Bridge(foreign,{},"aks-node2",None,None,None)

    def test_exact_preopening_join(self):
        rows=G.EIGHT
        for i in (0,1):
            for j in range(4):
                bad=[list(t) for t in rows]
                bad[i][j]='invalid'
                with self.assertRaises(ValueError): G.certify(8,bad)
        c=G.Lineage(G.certify(8,rows))
        self.assertIsNone(c.link(c.runs[0])['retry_of'])
        self.assertEqual(c.link(c.runs[1])['retry_of'],rows[1][2])
        l=M.launcher(c,M.pinset())
        script,_=l.script(opt.tools)
        self.assertEqual(script.count('limit=$(( $(utcus)+8500000 ))'),1)
        self.assertEqual(sha(script.encode()),'dbb1391ef21f782cf0778bf4bd2af52ee37696275fbc3574c7ae3668b079956e')

if __name__=="__main__":
    cli=argparse.ArgumentParser(allow_abbrev=False)
    G.arguments(cli)
    cli.add_argument("--tools",type=Path)
    cli.add_argument("--root",type=Path)
    opt=cli.parse_args()
    unittest.main(argv=[sys.argv[0]])
