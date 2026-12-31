"""Offline projected-context and optional Linux compilation checks."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("build_inputs", Path(__file__).with_name("context.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

EXPECTED={
    "control":"db6fd00ccf92aeb8143a34f3e1b569047a7ff6decc2612cfcb87a2dc4e8e9d3f",
    "agent":"1d465e8f92b2f4c3cfa5821c9debeb6385ff93c4e36ee97b4dee9875e85b610e"
}
RUNTIME={"control":{"operator32":0o555,"admission32":0o555},
         "agent":{"trg-agent":0o500,"trg31.o":0o400}}
CONTROL_PINS={"operator32":"fc7bdd8e63e88e4caecf46ae2955deeb45a7643f4d9dc0018780a9a2e3fbaf99",
              "admission32":"8192802cf28fee67f04ccc03cc82e38c7f423ed1b3337cc0088b090ad85c676b"}


class Checks(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.out=self.root/"ctx"

    def test_exact_inputs(self):
        self.assertEqual(m.materialize(opt.operator,opt.aks_root,self.out),EXPECTED)
        for kind,names in RUNTIME.items():
            src=self.out/kind
            files={p.relative_to(src).as_posix():p.read_bytes() for p in src.rglob("*") if p.is_file()}
            self.assertEqual(hashlib.sha256(m.sums(files)).hexdigest(),EXPECTED[kind])
            self.assertEqual(files.pop("SHA256SUMS"),m.sums({k:v for k,v in files.items() if k!="Dockerfile"}))
            self.assertFalse(any(".." in k or k.endswith((".key",".pem",".pfx",".env",".kubeconfig")) for k in files))
            dockerfile=files["Dockerfile"].decode()
            self.assertEqual(dockerfile.count("\nFROM scratch\n"),1)
            final=dockerfile.split("\nFROM scratch\n")[1].splitlines()
            self.assertEqual([x for x in final if x.startswith("COPY ")],
                             [f"COPY --from=build /out/{n} /{n}" for n in names])
        with self.assertRaises(FileExistsError):
            m.materialize(opt.operator,opt.aks_root,self.out)

    def test_wrong_parent(self):
        (self.root/"bgimage").mkdir()
        (self.root/"bgimage/toolchain.sh").write_bytes(b"exit 0\n")
        with self.assertRaisesRegex(ValueError,"source mismatch"):
            m.materialize(opt.operator,self.root,self.out)
        self.assertFalse(self.out.exists())

    def test_prepared_files(self):
        files=m.project("control",opt.operator,opt.aks_root)
        for name,(_,expected,_) in m.PATCH_IO.items():
            raw=files[m.NEW_PATH+"controller/prepared/"+name]
            self.assertEqual(hashlib.sha256(raw).hexdigest(),expected)
        files["operator/"+next(iter(m.PATCH_IO))]+=b"\n"
        with self.assertRaisesRegex(ValueError,"patch input drift"):
            m.prepatch(files)
        files[m.OLD_PATH+"controller/integration.patch"]+=b"\n"
        with self.assertRaisesRegex(ValueError,"integration patch drift"):
            m.prepatch(files)

    def test_wrong_inventory(self):
        for s in ("../not-input","/tmp/x","x\n","x.py\nx.py"):
            with self.assertRaises(ValueError):
                list(m.parse(("a"*64+"  "+s+"\n").encode()))
        with self.assertRaises(ValueError):
            list(m.parse(("b"*64+"  test.go\n").encode()*2))

    def test_compile(self):
        if not opt.compile:
            self.skipTest("pass --compile on Linux amd64 with the Go module cache and CLANG")
        self.assertEqual(m.materialize(opt.operator,opt.aks_root,self.out),EXPECTED)
        self.assertTrue(shutil.which("go") and shutil.which("bash") and Path(os.environ["CLANG"]).is_file())
        env={k:v for k,v in os.environ.items() if k in (
            "PATH","HOME","TMPDIR","GOPATH","GOMODCACHE","GOCACHE","CLANG","LD_LIBRARY_PATH")}
        env.update(GOPROXY="off",GOSUMDB="off",GONOPROXY="none",GOTELEMETRY="off",
                   GOMAXPROCS="2",GOMEMLIMIT="1900MiB",KUBECONFIG="/dev/null")
        trap=self.root/"patch"
        trap.write_text("#!/bin/sh\nexit 77\n")
        trap.chmod(0o700)
        env["PATH"]=str(self.root)+os.pathsep+env["PATH"]
        for kind,names in RUNTIME.items():
            out=self.root/kind
            p=subprocess.run(["bash","compile.sh",kind,str(out)],cwd=self.out/kind,env=env,
                             stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=420)
            self.assertEqual(p.returncode,0,p.stdout[-3000:])
            if kind=="control":
                self.assertIn("--- PASS: TestTRG32PilotPlacement",p.stdout)
            else:
                self.assertIn("native helper fixtures passed",p.stdout)
            for name,mode in names.items():
                target=out/name
                raw=target.read_bytes()
                self.assertEqual(raw[:6],b"\x7fELF\x02\x01")
                self.assertEqual(int.from_bytes(raw[18:20],"little"),247 if name.endswith(".o") else 62)
                self.assertEqual(stat.S_IMODE(target.stat().st_mode),mode)
                digest=hashlib.sha256(raw).hexdigest()
                self.assertIn(f"{digest}  {name}",p.stdout)
                if name in CONTROL_PINS:
                    self.assertEqual(digest,CONTROL_PINS[name])
                if name=="trg31.o":
                    self.assertIn(digest.encode(),(out/"trg-agent").read_bytes())
                print(name,digest,flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--operator",type=Path,required=True)
    parser.add_argument("--aks-root",type=Path,required=True)
    parser.add_argument("--compile",action="store_true")
    opt=parser.parse_args()
    unittest.main(argv=["test_images.py"],verbosity=2)
