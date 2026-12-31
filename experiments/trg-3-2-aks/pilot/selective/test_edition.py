"""Offline evidence-predicate checks. Test pins and records never leave the scratch directory."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import edition as E

class Qualification(unittest.TestCase):
    def test_isolated_edition(self):
        health=E.ROOT/"neuvector/live/health/build.py"
        aks=Path(os.environ.get("TRG_TEST_AKS31",E.ROOT.parent/"trg-3-1-aks")).resolve()
        self.assertEqual(E.sha(E.source(health)),E.BUILD)
        pins=dict(checker="sha256:"+"5"*64,http="sha256:"+"6"*64,elf="7"*64)
        with tempfile.TemporaryDirectory(dir=E.HERE) as temp:
            out=Path(temp)
            subprocess.run([sys.executable,"-I","-B",health,"edition",out,"--root",E.ROOT,
                "--checker",pins["checker"],"--http",pins["http"],"--elf",pins["elf"]],
                check=True,stdout=subprocess.PIPE)
            E.check_sources(out)
            original=E.inventory(out)
            E.verify(out,aks,pins)
            self.assertEqual(E.inventory(out),original)
            from review_combined import V
            nodes=[dict(NODE_NAME=x,NODE_UID=x+"-node",BOOT_ID=x+"-boot") for x in ("a","b")]
            meta=dict(scope_verified=True,worker="a",node_uid="a-node",boot="a-boot",cluster="c",
                      ns="n",ns_uid="n-uid",uid="leaf",restarts=0,exit_code=0,phase="Succeeded",
                      runtime="containerd://"+"9"*64,image="test@"+pins["checker"])
            receipt=dict({k:True for k in E.TESTS},pod="leaf",stage="attached_self_only",observed=True,
                         self_cgroup=2,trg31_ingress=True,trg31_egress=True,object_sha256=pins["elf"])
            def qualify(r):
                return V.qualify({"nodes.json":V.pack(nodes),
                    "leaf.json":V.pack(dict(qualified=True,identity=meta,receipt=r))},
                    dict(nodes=["a","b"],node="a",ns="n",position=dict(target_node=0)),
                    dict(ClusterUID="c",NamespaceUID="n-uid"),[dict(boot=x["BOOT_ID"]) for x in nodes])
            self.assertEqual(len(qualify(receipt)),64)
            for key in E.TESTS:
                with self.assertRaises(ValueError):qualify(dict(receipt,**{key:False}))
                without=receipt.copy()
                del without[key]
                with self.assertRaises((KeyError,ValueError)):qualify(without)
            with self.assertRaises(ValueError):qualify(dict(receipt,object_sha256="b"*64))
            # Only the disposable copy of a reader is altered here.
            with (out/"edition/neuvector/adapter/probe.py").open("ab") as f:f.write(b"\n")
            self.assertNotEqual(E.inventory(out),original)
            with self.assertRaises(ValueError):E.check_sources(out)

if __name__=="__main__":unittest.main()
