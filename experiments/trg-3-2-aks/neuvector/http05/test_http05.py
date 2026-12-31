"""Offline checks only. The test registry and digest tokens never leave a temporary directory."""
import argparse
import ast
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import edition as E
from edition import build,sha

HTTP="sha256:"+"1"*64
CONTROL="sha256:"+"2"*64
PARENT=None
WORK=None
AKS=None

def invoke(script,*args,ok=True):
    r=subprocess.run([sys.executable,"-I","-B",str(script),*map(str,args)],capture_output=True,timeout=45)
    if ok and r.returncode:raise AssertionError(r.stderr.decode()[-1500:]+r.stdout.decode()[-220:])
    if not ok and not r.returncode:raise AssertionError("accepted wrong identity")
    return r.stdout

def syntax(script):
    args=["wsl.exe","-d","Ubuntu-22.04","--"] if sys.platform=="win32" else []
    subprocess.run([*args,"bash","-n"],input=script,check=True,timeout=30)

def reconstruct(tmp):
    """Public recipe. No capture, credential or registry is required."""
    lab=HERE.parents[1]
    key="pilot/notify/review_event.py"
    r=E.module(E.extra(key),lab/key)
    lock=r.locked(lab/"pilot/selective/HTTP05.lock.json",r.HTTP05)
    pins=json.loads(lock)["pins"]
    builder=lab/"neuvector/live/health/build.py"
    r.locked(builder,pins["builder"])
    h=tmp/"http05"
    h.mkdir()
    invoke(builder,"edition",h,"--root",lab,"--checker",pins["checker"],"--http",pins["http"],"--elf",pins["elf"])
    with (h/"HTTP05.lock.json").open("xb") as f:f.write(lock)
    root=tmp/"event"
    invoke(lab/"pilot/notify/derive.py","--private-root",h,"--lock-sha256",r.HTTP05,"--out",root,
           "--images","sha256:f20ce2bf41a4e8cf8986598f76a1fe92653d4adfa220154b801e6700d94a2042",
           "sha256:788bb6f23d6f7b138da2738eb38201517dc97aabbd9f5efce47b5c2920c235bf",
           "sha256:4de4a61c0ca389f9c2dffb22eeea273308af5e41f440da91b42d45b9c8352253")
    r.edition(root)
    return root

def render(live,run,dst,phase="comparison",http=HTTP,campaign="nv32h-h5",ok=True):
    invoke(live/"series.py","--phase",phase,"--campaign",campaign,"--run",run,
           "--nodes","aks-test-a","aks-test-b","--registry","test.azurecr.io",
           "--http",http,"--out",dst,ok=ok)

class Render(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global PARENT
        td=tempfile.TemporaryDirectory(dir=HERE)
        cls.addClassCleanup(td.cleanup)
        cls.base=Path(td.name)
        if PARENT is None:PARENT=reconstruct(cls.base)
        cls.copy=cls.base/"copy"
        invoke(HERE/"edition.py","--root",PARENT,"--out",cls.copy,"--http",HTTP,"--control",CONTROL)
        cls.live=cls.copy/"comparison"/E.L
        cls.qualification=cls.copy/"qualification"
        cls.old=json.loads(build.plan())["positions"]

    def test_artifacts(self):
        names={p.relative_to(self.copy).as_posix():p.read_bytes() for p in self.copy.rglob("*")
               if p.is_file() and p!=self.copy/"SHA256SUMS"}
        self.assertEqual((self.copy/"SHA256SUMS").read_bytes(),build.sums(names))
        for mode,tail,size in [("qualification","-h5q",2),("comparison","-h5",16)]:
            p=self.copy/mode/E.N
            self.assertEqual(invoke(p/"http_plan.py"),(p/"http_plan.json").read_bytes())
            rows=json.loads((p/"http_plan.json").read_bytes())["positions"]
            self.assertEqual(len(rows),size)
            self.assertEqual([dict(x,id=x["id"].removesuffix(tail)+"-h5") for x in rows],self.old[:size])
            for k in ("pair.py","fetch.py","retire_ticket.py"):invoke(p/"live"/k,"--help")
            self.assertEqual((p/"live/relay.py").read_bytes(),(PARENT/E.L/"relay.py").read_bytes())
        self.assertNotIn("delete --raw",(self.live/"preserve.sh").read_text())
        self.assertNotIn('"release"',(self.live/"retire.ps1").read_text().split("ValidateSet(",1)[1].split(")",1)[0])
        self.assertIn("delete --raw",(self.qualification/E.L/"preserve.sh").read_text())
        self.assertIn('phase=="qualification"',(self.qualification/E.L/"retirement.py").read_text())

    def test_matrix(self):
        bodies=set()
        for row in self.old:
            run=row["id"]
            dst=self.base/run
            render(self.live,run,dst)
            doc=json.loads((dst/"case.json").read_bytes())
            self.assertEqual(doc["position"],row)
            self.assertEqual(doc["run"],run)
            self.assertEqual(doc["policy_scope"],"hc-deny-v1")
            self.assertEqual(doc["controlImage"],"test.azurecr.io/trg/nv32-control@"+CONTROL)
            self.assertEqual(doc["leaf"],"test.azurecr.io/trg/nv32-http@"+HTTP)
            self.assertEqual(doc["node"],doc["nodes"][row["target_node"]])
            for role in ("client","witness","control","source","reader","timer0","timer1","cost0","cost1","proof"):
                m=doc[role]["metadata"]
                self.assertEqual((m["name"],m["labels"]["trg32.io/link"]),(run+"-"+role,run))
            self.assertEqual(doc["reader"]["spec"]["serviceAccountName"],run+"-reader")
            d,=[x for x in doc["setup"] if x["kind"]=="Deployment"]
            self.assertEqual(bool(d["spec"]["template"]["spec"].get("initContainers")),row["arm"]=="TRG32")
            self.assertEqual(d["spec"]["template"]["metadata"]["labels"]["trg32.io/trial"],run)
            m,=[x["metadata"] for x in doc["setup"] if x["kind"]=="ConfigMap"]
            self.assertEqual((m["name"],m["namespace"]),(run,"trg31-hc-u"))
            bodies.add((dst/"run.sh").read_bytes())
        self.assertEqual(sum(r["stimulus"]=="control" for r in self.old),4)
        script,=bodies
        syntax(script)
        txt=script.decode()
        for marker in ('bridge withdraw REVOKED','bridge restore TRUSTED','/http publish','next_candidate(){',
                       'deliver REVOKED direct','deliver TRUSTED direct','handoff32(){','else ["trg31-anchor","trg31-decision"] end',
                       'doc=$(await_state TRUSTED 5 probe "$candidate")',
                       '[[ $phase == comparison && $campaign == nv32h-h5 ]]',
                       'relay.OUT=OUT/uid','require(doc["config"]["JournalUID"]==uid',
                       'trigger revoked "$((begin+5000000))"','trigger trusted "$((begin+65000000))"'):
            self.assertEqual(txt.count(marker),1,marker)
        self.assertIn('[[ -s "$run/reader-ready.json" ]]',txt)
        self.assertLess(txt.index("\nsensor\n"),txt.index('echo true > "$run/reader-ready.json"'))
        self.assertEqual(txt.count('pro exec -i "$tgt" -c trg31-gate -- /http publish'),1)
        self.assertIn('[[ $run =~ ^nv32h-0[1-8]-[12]-h5$',txt)
        self.assertIn('doc=$(handoff32 "$state") || return 4',txt)
        self.assertIn('local state=$1 op=applied',txt)
        self.assertNotIn("ignore-not-found",txt.split("handoff32(){")[1].split("deliver(){")[0])
        syntax((self.base/self.old[0]["id"]/"cleanup.sh").read_bytes())

    def test_qualification(self):
        q=self.qualification
        args=["--root",q,"--observer","passive"]
        if AKS:args+=["--aks",AKS]
        p=json.loads(invoke(q/"review_event.py",*args))
        self.assertEqual((p["counted"],p["mode"]),(False,"offline_render_only"))
        for i,(action,run) in enumerate([("render","nv32h-01-1-h5q"),("render","nv32h-01-2-h5q"),
                                         ("combined","nv32h-01-1-h5q")]):
            dst=self.base/("contrast"+str(i))
            invoke(q/"invoke_event.py","--root",q,action,"--run",run,"--observer","passive",
                   "--nodes","aks-test-a","aks-test-b","--registry","test.azurecr.io",
                   "--campaign","contrast-h05-event"+("-c" if i==2 else ""),"--out",dst)
            b=(dst/"run.sh").read_bytes()
            self.assertEqual(sha(b),p["script_sha256"][i])
            syntax(b)
            self.assertNotIn(b"bridge withdraw",b)
            self.assertIn(b'for expected in ("probe",):',b)
            self.assertIn(b"nv32h-01-[12]-h5q",b)
            self.assertIn(b"reader-ready.json",b)
            self.assertIn(b"next_candidate(){",b)
            self.assertFalse(json.loads((dst/"case.json").read_bytes())["contrast"]["counted"])

    def test_bridge_pins(self):
        for mode in ("comparison","qualification"):
            live=self.copy/mode/E.L
            a=(live/"actuator.py").read_text()
            t=ast.parse(a)
            for loop in ast.walk(t):
                if isinstance(loop,ast.For) and isinstance(loop.iter,ast.Call) and isinstance(loop.iter.func,ast.Attribute) and loop.iter.func.attr=="items":
                    pins=ast.literal_eval(loop.iter.func.value)
            self.assertEqual(set(pins),{"adapter.py","relay.py","http_plan.py","plan.py"})
            src=PARENT/E.N
            pristine=E.module((src/"install/bridge.py").read_bytes(),src/"install/bridge.py").content()
            pristine["relay.py"]=(src/"live/relay.py").read_bytes()
            self.assertEqual(pins,{k:sha(pristine[k]) for k in pins})
            self.assertIn(repr((live.parent/"http_plan.py").read_bytes()),a)
            self.assertNotEqual(pins["http_plan.py"],sha((live.parent/"http_plan.py").read_bytes()))
            self.assertLess(a.index('raise ValueError("foreign_trial")'),a.index("from relay import"))

    def test_refusals(self):
        for run in ("nv32h-01-1","nv32h-01-1-r1","nv32h-03-1-r2","nv32h-01-1-h5q","nv32h-09-2-h5"):
            render(self.live,run,self.base/"never",ok=False)
        for kwargs in ({"phase":"qualification"},{"http":CONTROL},{"campaign":"other"}):
            render(self.live,"nv32h-01-1-h5",self.base/"never",ok=False,**kwargs)
        invoke(self.qualification/"invoke_event.py","--root",self.qualification,"render",
               "--run","nv32h-01-1-h5","--observer","passive","--nodes","aks-test-a","aks-test-b",
               "--registry","test.azurecr.io","--campaign","contrast-h05-event","--out",self.base/"never",ok=False)
        self.assertFalse((self.base/"never").exists())

    def test_no_incoherent_handoff(self):
        run="nv32h-01-1-h5"
        script=self.live/"handoff.py"
        hand=E.module(script.read_bytes(),script)
        def proof(rv="1",identity="journal",generation="2",op="pending"):
            record='{"Generation":2,"State":"REVOKED"}'
            journal=dict(metadata=dict(uid="journal",resourceVersion="1"),data=dict(record=record))
            root=dict(data=dict(record=record))
            channel=dict(data=dict(state="REVOKED",generation=generation,operational=op))
            end=dict(metadata=dict(uid=identity,resourceVersion=rv),data=dict(record=record))
            rows=iter((journal,root,channel,end))
            calls=[]
            def read(ns,k):
                calls.append((ns,k))
                return next(rows)
            result=hand.read_cycle(read,run,"journal","REVOKED","pending")
            self.assertEqual(calls,[("trg31-hc-u",run),("trg31-hc-a","trg31-anchor"),
                                    ("trg31-hc-a","trg31-decision"),("trg31-hc-u",run)])
            return result
        self.assertEqual(len(proof()),4)
        self.assertIsNone(proof(rv="2"))
        self.assertIsNone(proof(generation="1"))
        self.assertIsNone(proof(op="applied"))
        with self.assertRaises(ValueError):proof(identity="foreign")

    def test_contexts(self):
        if not WORK:self.skipTest("provide --work to test source pins")
        p=build.context("control",WORK/"ht05-notification/control")
        h=build.context("http",WORK/"build-http05/http")
        self.assertEqual(sha(build.sums(p)),"9d2cfe01cf4421c424e7da5ac64e9371d0cd11e4233d0d5c8b0aa061d6331861")
        self.assertEqual(sha(build.sums(h)),"692edf137164278a1d767c4dd1589b65ec4f889f8f2ea060c180eab2d23c9d60")
        path=self.base/"staged"
        build.write(path,p)
        overlay=path/build.NV/"adapter/overlay.py"
        go=E.module(overlay.read_bytes(),overlay).assignments()
        match=r'"(nv32h-[^"]+)":"(TRG32|NeuVector)"'
        expected={r["id"]:r["arm"] for r in self.old}
        expected.update({r["id"]+"q":r["arm"] for r in self.old[:2]})
        for body in (go,h["scoped.go"].decode()):
            self.assertEqual(dict(re.findall(match,body)),expected)
        with self.assertRaises(ValueError):build.context("http",WORK/"ht05-notification/control")

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--root",type=Path)
    cli.add_argument("--work",type=Path)
    cli.add_argument("--aks",type=Path)
    opt=cli.parse_args()
    if opt.root:PARENT=opt.root.resolve()
    WORK=opt.work
    AKS=opt.aks
    unittest.main(argv=[sys.argv[0],"-v"])
