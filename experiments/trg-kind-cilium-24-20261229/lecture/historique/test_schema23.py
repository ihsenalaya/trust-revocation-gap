"""Rejeu public et contrôles négatifs du diagnostic du pilote historique."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("schema23",ROOT/"schema23.py")
s = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(s)
PUBLIC = ROOT/"mesures/observations.json"


class Historical(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dest = Path(self.temp.name)/"result"
        self.data = json.loads(s.raw(PUBLIC,s.PUBLIC))

    def test_tables(self):
        s.main(["--public",str(PUBLIC),str(self.dest)])
        def all_files(folder):
            return {f.name:f.read_bytes() for f in folder.iterdir()}
        self.assertEqual(all_files(ROOT/"mesures"),all_files(self.dest))

    def test_prerequisite_failure(self):
        samples = self.data["samples"]
        for i in (0,8,9,10):
            row = s.check_order(samples[i])
            self.assertEqual(row["depot_non_vide"],"BLOCAGE")
            self.assertTrue(all(v=="NE" for v in list(row.values())[3:]))
        for i in range(1,8):
            row = s.check_order(samples[i])
            self.assertEqual(row["nom_pod"],"BLOCAGE")
            self.assertTrue(all(v=="OK" for v in list(row.values())[2:6]))
            self.assertTrue(all(v=="NE" for v in list(row.values())[7:]))

    def test_table_in_report(self):
        text = (ROOT / "DIAGNOSTIC.md").read_text(encoding="utf-8")
        def seconds(ns):
            return f"{ns/1e9:.3f}".replace(".",",").replace("-","−")
        for r in self.data["samples"]:
            times = f"{seconds(r['start_ns'])} à {seconds(r['end_ns'])}"
            versions = " / ".join(str(r[k]) for k in ("repository","spec_revision","realized"))
            identities = r["identity"] + " / " + r["cep_identity"]
            row = (str(r["index"]),times,versions,r["endpoint_state"],r["enabled"],identities)
            self.assertIn("| " + " | ".join(row) + " |",text)

    def test_nonconsecutive(self):
        self.data["samples"].pop(2)
        with self.assertRaises(ValueError):
            s.render(self.data,self.dest)
        self.assertFalse(self.dest.exists())

    def test_unilateral_entries(self):
        row=self.data["samples"][3]
        row["rules"][1]["ingress"]=row["rules"][0]["ingress"]
        with self.assertRaises(ValueError):
            s.check_order(row)

    def test_tampered_projection(self):
        path = self.dest.parent/"modified.json"
        path.write_bytes(PUBLIC.read_bytes()+b"\n")
        with self.assertRaises(ValueError):
            s.main(["--public",str(path),str(self.dest)])
        self.assertFalse(self.dest.exists())


if __name__=="__main__":
    unittest.main()
