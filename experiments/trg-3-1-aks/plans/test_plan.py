"""Tests isolés avec les seuls imports vérifiés. Aucune soumission terrain."""
import copy
import csv
import io
import json
from pathlib import Path
import runpy
import sys
import unittest

BUILD = runpy.run_path(str(Path(__file__).with_name("build.py")))
IMPORT = runpy.run_path(str(Path(__file__).with_name("import_sources.py")))


class Matrices(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = BUILD["read_sources"](ROOT)
        cls.rows = BUILD["make_plan"](cls.data)

    def test_import_pinned(self):
        manifest = IMPORT["source_list"]()
        self.assertEqual(len(manifest), 26)
        key = manifest["coverage"]
        raw = (ROOT/key[0]/key[1]).read_bytes()
        IMPORT["verify"](raw, *key[2:])
        with self.assertRaises(ValueError):
            IMPORT["verify"](raw+b" ", *key[2:])
        with self.assertRaises(ValueError):
            IMPORT["verify"](raw, "0"*40, key[3])

    def test_filiation(self):
        original = [r for r in self.rows if r["famille"] == "historique_31"]
        self.assertEqual(len(original), 420)
        self.assertEqual([r["id"] for r in original], [t["id"] for t in self.data["coverage"]])
        self.assertEqual({r["version"] for r in original}, {"AKS-3.1-multi"})
        self.assertEqual([r["stimulus"] for r in original],
                         self.data["v10"]["main"] + self.data["v25"]["p2"])
        self.assertEqual(sum(r["statut_initial"] == "NOT_RUN" for r in self.rows), 898)

    def test_pilots_and_controls(self):
        self.assertEqual([r["id"] for r in self.rows[14:16]], ["qual-p2-plan-01","qual-p2-plan-04"])
        self.assertEqual([r["version_source"] for r in self.rows[14:16]], ["2.5-kind"]*2)
        for t in self.rows[:2]:
            event = t["execution"]["window"]
            self.assertEqual(event["duration_s"], 30)
            self.assertEqual([event["events"][i]["offset_ms"] for i in (0,-1)], [3000,13000])
        for t in self.rows[10:14]:
            self.assertEqual(t["execution"]["window"]["events"], [])
        self.assertEqual(len({t["id"] for t in self.rows if t["famille"] == "controle_origine"}), 39)

    def test_preserve_orders(self):
        self.assertEqual([r["stimulus"] for r in self.rows if r["famille"] == "principal_31"],
                         self.data["order"])
        self.assertEqual([r["stimulus"] for r in self.rows if r["serie"] == "bg"],
                         self.data["bg_order"])
        self.assertEqual(len(list(BUILD["paired"](self.rows))), 159)

    def test_faults(self):
        for fault in self.data["eb"]["faults"]["only_C"]:
            items = [r for r in self.rows if r["stimulus"].get("scenario") == fault]
            self.assertEqual(len(items), 6)
            self.assertEqual(set(r["version"] for r in items), {"AKS-3.1-C"})
            self.assertEqual(sum(r["stimulus"]["injection"] for r in items), 3)

    def test_refuse_mutations(self):
        changed = copy.deepcopy(self.rows)
        changed[0]["id"] = changed[1]["id"]
        with self.assertRaises(ValueError):
            BUILD["validate"](changed, self.data)
        changed = copy.deepcopy(self.rows)
        first = next(t for t in changed if t["famille"] == "apparie_historique")
        first["stimulus"] = dict(first["stimulus"], workers=32)
        with self.assertRaises(ValueError):
            BUILD["validate"](changed, self.data)
        bad = dict(self.data, coverage=self.data["coverage"][::-1])
        with self.assertRaises(ValueError):
            BUILD["historical_checks"](bad)

    def test_budget_and_output(self):
        result = BUILD["render"](self.data)
        self.assertEqual(result, BUILD["render"](self.data))
        self.assertEqual([json.loads(s) for s in result["plan.jsonl"].splitlines()], self.rows)
        entries = list(csv.DictReader(io.StringIO(result["coverage.csv"])))
        self.assertEqual(sum(int(r["prevu"]) for r in entries), 898)
        self.assertTrue(all(r["tente"] == r["favorable"] == "0" and
                            r["prevu"] == r["restant"] for r in entries))
        self.assertEqual(sum(r["total_s"] for r in BUILD["budget"](self.rows)), 221579)


if __name__ == "__main__":
    ROOT = Path(sys.argv.pop(1))
    unittest.main(verbosity=1)
