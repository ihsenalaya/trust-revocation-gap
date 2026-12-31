"""Offline guards. Tests use the frozen H5R edition, never write observation tables."""
import argparse,ast,json,sys,tempfile,unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import check as V
from check import A,L,pins,sha,E
from make import files,C

ONE="nv32h-01-1-h5r"
TWO="nv32h-01-2-h5r"

class Links(unittest.TestCase):
    def test_denial(self):
        for run in (ONE[:-1],ONE+"q","nv32h-02-1-h5r",ONE+"-a",ONE+" "):
            with self.assertRaises(ValueError):A.link(run)

    def test_only_first_retried(self):
        a,b=A.link(ONE),A.link(TWO)
        self.assertEqual(a["retry_of"],b["source_sha256"])
        self.assertIsNone(b["retry_of"])
        self.assertNotEqual(a["run"],b["run"])

    def test_input(self):
        if not opt.original:self.skipTest("H5 private origin omitted")
        for run in (ONE,TWO):L.parent_check(opt.original,opt.captures,run)
        with self.assertRaises(ValueError):
            L.parent_check(opt.original,opt.captures,"nv32h-04-2-h5r")
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            with self.assertRaises(ValueError):
                L.parent_check(opt.original,Path(tmp),ONE)

    def test_context_requirement(self):
        self.assertNotEqual(V.H.HTTP,pins.HTTP)
        self.assertNotEqual(V.H.CONTROL,pins.CONTROL)
        self.assertEqual(C.B.plan("-h5r"),C.PLAN)
        self.assertEqual(L.transport()[0],pins.POOL)
        self.assertIn("-h5r$",L.transport()[1])
        self.assertNotIn("-h5$",L.transport()[1])

    def test_edition(self):
        if not opt.root:self.skipTest("H5 event root omitted")
        f=files(opt.root,pins.HTTP,pins.CONTROL)
        self.assertEqual(sha(f["SHA256SUMS"]),pins.TOOLS)
        self.assertEqual(sha(f["comparison/"+E.L+"pair.py"]),V.PAIR)
        with self.assertRaises(ValueError):files(opt.root,V.H.HTTP,pins.CONTROL)

    def test_public_guard(self):
        T=V.reviewer()
        self.assertEqual(T.H.names(1),("h5r-01.csv","h5r-01-delays.csv"))
        self.assertIn("retry_of",T.H.EXTRA)
        self.assertEqual(T.H.PLAN,sha(C.PLAN))

    def test_render_and_replay(self):
        if not opt.tools:self.skipTest("H5R tools omitted")
        T=V.reviewer()
        P,X=T.load(opt.tools)
        self.assertIs(P,X.P)
        self.assertEqual(P.H.plan(),json.loads(C.PLAN))
        self.assertEqual(len(P.H.positions()),16)
        text,arm=L.script(opt.tools)
        self.assertEqual(sha(text.encode()),pins.SCRIPT)
        self.assertIn("nv32h-01-1-h5r|nv32h-01-2-h5r) : ;; *) exit 4 ;;",text)
        self.assertEqual(text.count(" > \"$run/lineage.json\""),2)
        for run in (ONE,TWO):
            self.assertIn(E.pack(A.link(run)).decode().strip(),text)
            doc=arm.project(run,["aks-node1","aks-node2"],"trg31.azurecr.io",pins.HTTP,"comparison","nv32h-h5r")
            self.assertEqual(doc["position"]["id"],run)
            self.assertEqual(doc["campaign"],"nv32h-h5r")
        for wrong in ("nv32h-h5","nv32h-h5q"):
            with self.assertRaises(ValueError):
                arm.project(ONE,["aks-node1","aks-node2"],"trg31.azurecr.io",pins.HTTP,"comparison",wrong)
        live=T.H.lock(opt.tools)
        self.assertEqual(P.A.Bridge(TWO,{},"aks-node2",None,None,None).actions,("withdraw","restore"))
        for foreign in (ONE,TWO[:-1],TWO+"q"):
            with self.assertRaises(ValueError):
                P.A.Bridge(foreign,{},"aks-node2",None,None,None)
        if opt.original:
            original=V.H.lock(opt.original)
            def mounted(base):
                body=(base/"actuator.py").read_bytes()
                tree=ast.parse(body)
                pin=next(node for node in tree.body if isinstance(node,ast.For))
                return ast.literal_eval(pin.iter.func.value)
            self.assertEqual(mounted(original),mounted(live))
            self.assertEqual(mounted(live)["relay.py"],sha((live/"relay.py").read_bytes()))
            self.assertEqual((original/"relay.py").read_bytes(),(live/"relay.py").read_bytes())
            self.assertIn(repr((live.parent/"http_plan.py").read_bytes()),(live/"actuator.py").read_bytes().decode())
        self.assertNotIn(b"delete --raw",(live/"preserve.sh").read_bytes())
        self.assertNotIn(b"Invoke-TrgNvRelease",(live/"retire.ps1").read_bytes())
        self.assertIn(b"-h5r$",(live/"retire.ps1").read_bytes())
        self.assertIn(b"-h5r$",(live/"pull.sh").read_bytes())

if __name__=="__main__":
    cli=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("root","original","captures","tools"):cli.add_argument("--"+k,type=Path)
    opt,rest=cli.parse_known_args()
    unittest.main(argv=[sys.argv[0],*rest])
