"""Contrôles structurels JSON, sans serveur, réseau, promtool ni PyYAML."""
import json
from pathlib import Path
import re
import runpy
import unittest

HERE = Path(__file__).resolve().parent
GEN = runpy.run_path(str(HERE/"generate.py"))
DASH = "grafana/dashboards/trg31.json"


def no_duplicates(pairs):
    out = dict(pairs)
    if len(out)!=len(pairs):
        raise ValueError("duplicate key")
    return out


class Monitoring(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = GEN["documents"]()
        cls.files = {p:json.loads((HERE/p).read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)
                     for p in cls.expected}
        cls.dash = cls.files[DASH]
        cls.jobs = cls.files["prometheus/prometheus.yml"]["scrape_configs"]
        cls.rules = cls.files["prometheus/rules.yml"]["groups"][0]["rules"]

    def test_published(self):
        self.assertEqual(self.files,self.expected)
        self.assertEqual(self.files["prometheus/prometheus.yml"]["rule_files"],["rules.yml"])

    def test_layout(self):
        ds = self.files["grafana/provisioning/datasources/trg31.yaml"]["datasources"][0]
        self.assertFalse(ds["editable"])
        grid = set()
        for i,p in enumerate(self.dash["panels"],1):
            self.assertEqual(p["id"],i)
            a = p["gridPos"]
            for x in range(a["x"],a["x"]+a["w"]):
                for y in range(a["y"],a["y"]+a["h"]):
                    self.assertNotIn((x,y),grid)
                    self.assertTrue(0<=x<24 and y>=0)
                    grid.add((x,y))
            if p["type"]=="row":
                continue
            self.assertEqual(ds["uid"],p["datasource"]["uid"])
            self.assertTrue(p["targets"])
            for t in p["targets"]:
                self.assertEqual(ds["uid"],t["datasource"]["uid"])
                self.assertNotEqual(t["range"],t.get("instant",False))

    def test_scope(self):
        self.assertEqual(len(self.jobs),5)
        for job in self.jobs:
            self.assertNotIn("insecure_skip_verify",str(job))
            self.assertGreater(job["sample_limit"],0)
            if job["job_name"] in {"trg31-verifier","trg31-cadvisor"}:
                self.assertEqual(job["scheme"],"https")
                self.assertTrue(all(".invalid:" in h for h in job["static_configs"][0]["targets"]))
            else:
                sd = job["kubernetes_sd_configs"][0]
                self.assertEqual(sd,dict(role="pod",namespaces=dict(names=["trg31-system"])))
                name = job["job_name"][6:]
                self.assertTrue(any(r.get("regex")==name and r.get("action")=="keep" for r in job["relabel_configs"]))
                if name=="webhook":
                    self.assertEqual(job["tls_config"]["server_name"],"webhook.trg31-system.svc")
                    self.assertEqual(job["scheme"],"https")

    def test_alerts(self):
        self.assertEqual(len(self.rules),len(set(r["alert"] for r in self.rules)))
        for r in self.rules:
            self.assertIn(r["labels"]["severity"],("warning","critical"))
            self.assertRegex(r["for"],r"^[0-9]+[ms]$")
            self.assertRegex(r["alert"],r"^TRG31[A-Z][A-Za-z]+$")
        self.assertTrue(any(r["alert"]=="TRG31LeaseShort" and "allowed_pods > 0" in r["expr"] for r in self.rules))

    def test_queries(self):
        queries = [t["expr"] for p in self.dash["panels"] for t in p.get("targets",[])]
        queries.extend(r["expr"] for r in self.rules)
        metrics = set()
        for expr in queries:
            self.assertNotIn(" or vector(0)",expr)
            clean = re.sub('"[^"]*"', "", expr)
            self.assertNotIn('"',clean)
            stack = []
            for token in clean:
                if token in "([{":
                    stack.append(token)
                elif token in ")]}":
                    self.assertEqual(stack.pop(),"([{"[")]}".index(token)])
            self.assertFalse(stack)
            metrics.update(re.findall(r"\btrg31_[a-z_]+",clean))
        agent = {"trg31_agent_"+key for key in ["up","allowed_pods","bound_pods","lease_seconds",
                    "queue_depth","events_total","drops_total","packets_total"]}
        other = {"trg31_"+key for key in ["operational","decisions_total","reconcile_duration_seconds_bucket",
                    "reconcile_failures_total","trace_failures_total","queue_depth","backoff_seconds",
                    "admissions_total","admission_malformed_total","verifier_issues","verifier_delay_seconds",
                    "verifier_verdict"]}
        self.assertEqual(metrics,agent | other)
        cad = next(j for j in self.jobs if j["job_name"]=="trg31-cadvisor")
        pattern = cad["metric_relabel_configs"][-1]["regex"]
        self.assertTrue(all(re.fullmatch(pattern,m) for m in re.findall(r"\bcontainer_[a-z_]+"," ".join(queries))))


if __name__=="__main__":
    unittest.main()
