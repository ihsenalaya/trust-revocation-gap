"""Tests isolés du lecteur de signaux et des documents de provisionnement."""
from pathlib import Path
import runpy
import re
import unittest
from unittest.mock import patch

BASE = Path(__file__).resolve().parent
C = runpy.run_path(str(BASE/"collect.py"))
G = runpy.run_path(str(BASE/"generate.py"))


def corpus():
    times = dict(before=dict(MonoLo=60,UTC=160,MonoHi=62),
                 after=dict(MonoLo=82,UTC=182,MonoHi=83))
    base = dict(run="private-run",backend="E",**times)
    ids = dict(backend="E",anchor_uid="private-anchor",anchor_rv="4",generation=2,
               assessment_uid="private-assessment",workload_uid="private-workload",image="private-image")
    commit = dict(base,**dict(ids,event="anchor_commit",state="REVOKED",side="blue",isolation="drain",ack=True))
    guard = dict(base,event="admission",allowed=False,uid="private-id")
    row = dict(ids,seq=1,session="private-session",role="blue",observation_only=False,
               pod_uid="private-pod",reason="withdrawal",transition_bound=True,updated=True,applied=True,
               event_received_mono_ns=90,received_mono_ns=90,active_lo_ns=100,active_hi_ns=130,
               mono_lo_ns=170,mono_hi_ns=180,boot_id="private-boot",node="private-node")
    return {"controller.jsonl":[commit],"guard.jsonl":[guard],"agent-test.jsonl":[row]}


def synthetic(data):
    func = C["cluster"]
    names = [Path(p) for p in data if p.startswith("agent-")]
    with patch.object(Path,"glob",return_value=names), patch.dict(func.__globals__,rows=lambda p:data[p.name]):
        return func(Path("."))


class Collector(unittest.TestCase):
    def test_alignment(self):
        text = synthetic(corpus())
        self.assertIn('trg31_bg_file_matching_pods{action="drain",arm="E"} 1',text)
        self.assertIn('trg31_bg_file_agent_delay_seconds{action="drain",arm="E",bound="hi"} 4e-08',text)
        self.assertNotIn("private",text)

    def test_missing_pod(self):
        data = corpus()
        data["agent-b.jsonl"] = [dict(data["agent-test.jsonl"][0],pod_uid="another",session="other",reason="gate_deny")]
        text = synthetic(data)
        self.assertNotIn("file_agent_delay_seconds",text)
        self.assertIn('file_blue_pods{arm="E"} 2',text)

    def test_duplicates(self):
        for name in corpus():
            data = corpus()
            data[name] *= 2
            with self.assertRaises(ValueError):
                synthetic(data)

    def test_corruption(self):
        for k,v in (("assessment_uid",""),("image","other"),("generation",3),("observation_only",True),
                    ("anchor_rv","5"),("seq",3),("mono_hi_ns",10),("event_received_mono_ns",100)):
            data = corpus()
            data["agent-test.jsonl"][0][k] = v
            with self.assertRaises(ValueError):
                synthetic(data)

    def test_numeric(self):
        for value in ('{"x":1,"x":2}',"NaN","Infinity"):
            with self.assertRaises(ValueError):
                C["decode"](value)


class Documents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = G["documents"]()
        cls.dash = cls.docs["grafana/dashboards/trg31bg.json"]
        cls.jobs = cls.docs["prometheus/prometheus.yml"]["scrape_configs"]
        cls.alerts = cls.docs["prometheus/rules.yml"]["groups"][0]["rules"]

    def test_generated(self):
        self.assertEqual(len(self.docs),5)
        for name,expected in self.docs.items():
            self.assertEqual(C["decode"]((BASE/name).read_bytes()),expected)

    def test_layout(self):
        grid = set()
        source = self.docs["grafana/provisioning/datasources/trg31bg.yaml"]["datasources"][0]
        self.assertEqual(len(self.dash["panels"]),40)
        for i,p in enumerate(self.dash["panels"],1):
            self.assertEqual(p["id"],i)
            a = p["gridPos"]
            for x in range(a["x"],a["x"]+a["w"]):
                for y in range(a["y"],a["y"]+a["h"]):
                    self.assertTrue(0<=x<24 and y>=0)
                    self.assertNotIn((x,y),grid)
                    grid.add((x,y))
            if p["type"]!="row":
                self.assertEqual(p["datasource"]["uid"],source["uid"])
                self.assertTrue(p["targets"])

    def test_scope(self):
        self.assertEqual(len(self.jobs),3)
        for job in self.jobs:
            self.assertGreater(job["sample_limit"],0)
            self.assertNotIn("insecure_skip_verify",str(job))
            if "static_configs" in job:
                self.assertEqual(job["scheme"],"https")
                self.assertTrue(all(".invalid:" in h for h in job["static_configs"][0]["targets"]))
            else:
                sd = job["kubernetes_sd_configs"][0]
                self.assertEqual(sd,dict(role="pod",namespaces=dict(names=["trg31-bg-system"])))
                self.assertTrue(any(r.get("regex")=="agent" and r["action"]=="keep" for r in job["relabel_configs"]))

    def test_queries(self):
        self.assertEqual(len(set(a["alert"] for a in self.alerts)),15)
        all_expr = [t["expr"] for p in self.dash["panels"] for t in p.get("targets",[])]
        all_expr.extend(a["expr"] for a in self.alerts)
        for expr in all_expr:
            self.assertNotIn("or vector(0)",expr)
            clean = re.sub('"[^"]*"', "", expr)
            self.assertNotIn('"',clean)
            stack = []
            for token in clean:
                if token in "([{":
                    stack.append(token)
                elif token in ")]}":
                    self.assertEqual(stack.pop(),"([{"[")]}".index(token)])
            self.assertFalse(stack)
            self.assertTrue(all(name.startswith(("trg31_bg_","trg31_agent_"))
                                for name in re.findall(r"\btrg31_[a-z_]+",clean)))
            self.assertFalse("loop_" in clean and "file_" in clean)


if __name__=="__main__":
    unittest.main()
