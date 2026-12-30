"""Direct rendering checks without persistent identity, cloud or cluster."""
import json
from pathlib import Path
import sys
import types
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import render,layout

def previous():
    return dict(metadata=dict(namespace="trg-q1"),status=dict(phase="Succeeded"),
           spec=dict(serviceAccountName="q1-collector",containers=[dict(env=[dict(name=k,value=k) for k in render.KEYS])]))

def options(block):
    return types.SimpleNamespace(registry="sample.azurecr.io",block=block,attempt=1,
        digest="sha256:"+"0"*64,revision="2"*40,node="n02")


class Tests(unittest.TestCase):
    def test_render(self):
        names=set()
        for block,workers in [("s120",[1,4]),("s180",[4,1])]:
            objects=list(render.render(options(block),previous()))
            self.assertEqual(len(objects),29)
            self.assertEqual([o["kind"] for o in objects],["Role","RoleBinding"]+
                  ["ArtifactTrustAssessment"]*24+["NetworkPolicy","ConfigMap","Pod"])
            for i,o in enumerate(objects):
                meta=o["metadata"]
                self.assertEqual(meta["namespace"],"trg31-hc-a" if i<26 else "trg-q1")
                key=meta["namespace"],o["kind"],meta["name"]
                self.assertNotIn(key,names)
                names.add(key)
            self.assertTrue(objects[-2]["immutable"])
            code=objects[-2]["data"]
            for filename,v in code.items():
                if filename.endswith(".py"):compile(v,filename,"exec")
            config=json.loads(code["trial.json"])
            self.assertEqual(config["items"],layout.layout(block,1)["items"])
            self.assertEqual([x["workers"] for x in config["items"]],workers)
            self.assertEqual({x["binary"] for x in config["items"]},{layout.SAT})
            self.assertEqual(config["min_spacing_ns"],500000000 if block=="s120" else 333333334)
            self.assertEqual(config["delay_ns"],10**9)
            for k,v in config["code"].items():self.assertEqual(render.sha(code[k].encode()),v)
            for x in config["items"]:
                atas=list(render.assessments(config,x))
                self.assertEqual({a["spec"]["stalenessBudget"] for a in atas},{"9s" if block=="s120" else "6s"})
                self.assertTrue(all(set(a["spec"]["enforcementPolicy"].values())=={"audit"} for a in atas))

    def test_reject(self):
        for key,value in (("registry","bad"),("revision","bad"),("digest","tag"),("node","?")):
            o=options("s120")
            setattr(o,key,value)
            with self.assertRaises(ValueError):list(render.render(o,previous()))
        bad=previous()
        bad["status"]["phase"]="Running"
        with self.assertRaises(ValueError):list(render.render(options("s120"),bad))


if __name__=="__main__":
    unittest.main()
