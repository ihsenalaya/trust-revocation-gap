"""Contrôles hors ligne de la reprise, sur le préfixe public et des maquettes temporaires."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[1]


def module(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


c = module(ROOT / "analyse/concordance.py")
v = module(ROOT / "verify.py")
CAMPAIGN = c.ledger.CAMPAIGN
PARENT = ROOT / "v2.2" / CAMPAIGN


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


class Origin(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.current = self.root / "v2.3" / CAMPAIGN
        self.checks = self.root / "checks"
        self.checks.mkdir()
        old = self.root / "v2.2" / CAMPAIGN
        (old / "plans").mkdir(parents=True)
        for name in ("plans/protocol-2.1.yaml", "plans/lineage-2.1.json", "protocol.yaml"):
            shutil.copyfile(PARENT / name, old / name)
        shutil.copyfile(ROOT / "checks/base-3989f96.json", self.checks / "base-3989f96.json")
        self.plan = dict(c.load(old / "protocol.yaml"), version="2.3-kind",
                         previous_protocol_sha256=c.ledger.PROTO, parent_journal_sha256=c.ledger.BASE,
                         parent_journal_bytes=c.ledger.PARENT_BYTES)
        write(self.current / "tools/complete.py", "test complete")
        write(self.current / "tools/filter_23.py", "test filter")
        write(self.checks / "complete.json", dict(complete=False))
        write(self.checks / "journal.sha256", c.ledger.BASE)
        self.authority = Mock()
        link = patch.object(c.ledger, "load_support", return_value=self.authority)
        self.load_support = link.start()
        self.addCleanup(link.stop)
        self.issue()

    def issue(self):
        write(self.current / "protocol.yaml", self.plan)
        self.child = c.digest(self.current / "protocol.yaml")
        self.authority.authorized.return_value = self.child
        self.status = dict(complete=False, journal=c.ledger.BASE, protocol=self.child,
                           version=self.plan["version"], report=c.digest(self.checks / "complete.json"))
        write(self.root / "export/status.json", self.status)
        paths = (self.current / "protocol.yaml", self.current / "tools/complete.py",
                 self.checks / "complete.json", self.current / "tools/filter_23.py")
        write(self.checks / "pins.txt", "".join(c.digest(f)+"  "+f.name+"\n" for f in paths))

    def test_rejeu_23_sans_tentative_supplementaire(self):
        plan, child, prefix = c.provenance(self.root)
        self.assertEqual((plan["version"],child), ("2.3-kind",self.child))
        self.assertEqual(prefix, c.load(PARENT / "plans/lineage-2.1.json"))
        self.load_support.assert_called_once_with(self.root, "lineage.py")
        self.authority.authorized.assert_called_once_with(self.root)

    def test_refus_autorisation_meme_si_aucune_tentative(self):
        self.authority.authorized.side_effect = ValueError("refus")
        with self.assertRaisesRegex(ValueError, "refus"):
            c.provenance(self.root)

    def test_fausse_filiation(self):
        self.plan["previous_protocol_sha256"] = "0"*64
        self.issue()
        with self.assertRaises(ValueError):
            c.provenance(self.root)

    def test_plan_reordonne_meme_avec_nouvelles_empreintes(self):
        self.plan["p2"].reverse()
        self.issue()
        with self.assertRaises(ValueError):
            c.provenance(self.root)

    def test_statut_22_perime(self):
        write(self.root / "export/status.json", dict(self.status, protocol=c.ledger.PROTO,version="2.2-kind"))
        with self.assertRaises(ValueError):
            c.provenance(self.root)

    def test_filtre_remplace(self):
        shutil.copyfile(PARENT / "tools/filter_22.py", self.current / "tools/filter_23.py")
        with self.assertRaises(ValueError):
            c.provenance(self.root)

    def test_diagnostic_docker_entier(self):
        output = self.root / "sortie"
        expected = self.root / "synthese/docker"
        with patch.object(v, "D", self.root), contextlib.redirect_stdout(io.StringIO()):
            for folder in (output, expected):
                write(folder / "DIAGNOSTIC.md", "données de test\n")
                write(folder / "mesures.csv","exact\n")
            v.compare_replay("docker",output)
            write(output / "mesures.csv","exact \n")
            with self.assertRaises(ValueError):
                v.compare_replay("docker",output)
            (output / "mesures.csv").unlink()
            with self.assertRaises(ValueError):
                v.compare_replay("docker",output)
            for folder in (output,expected):
                (folder / "DIAGNOSTIC.md").unlink()
            with self.assertRaisesRegex(ValueError,"diagnostic Docker absent"):
                v.compare_replay("docker",output)


class Registers(unittest.TestCase):
    def setUp(self):
        self.child = hashlib.sha256(b"test 2.3").hexdigest()
        self.prefix = c.load(PARENT / "plans/lineage-2.1.json")
        self.new = c.csvrows(ROOT / "export/new-attempts.csv")[:259]
        self.main = c.csvrows(ROOT / "export/attempts.csv")[:391]
        self.coverage = c.csvrows(ROOT / "export/coverage.csv")
        self.supp = c.csvrows(ROOT / "export/supplementary.csv")
        self.qual = c.csvrows(ROOT / "export/qualifications.csv")
        for r in self.coverage:
            if r["lane"] == "p2":
                r.update(outcome="unrun",protocol="",version="",planned_protocol=self.child)
        for r in self.qual:
            if r["lane"] == "p2":
                r.update(status="unrun",protocol=self.child)

    def validate(self):
        c.generations(self.child,self.prefix,self.new,self.main,self.coverage,self.supp,self.qual)

    def test_prefixe_seul_et_reprise_23(self):
        self.validate()
        item = dict(self.new[-1],version="2.3-kind",protocol=self.child,attempt="test")
        self.new.append(item)
        self.validate()
        self.new.append(dict(item,stage="main",attempt="principal"))
        self.main.append(self.new[-1])
        next(r for r in self.coverage if r["lane"]=="p2").update(
            outcome="failed",version="2.3-kind",protocol=self.child,planned_protocol="")
        self.validate()

    def test_rejet_modification_pilote_21(self):
        self.new[0]["version"]="2.2-kind"
        with self.assertRaises(ValueError):
            self.validate()

    def test_rejet_reattribution_pilote_22(self):
        self.new[-1].update(protocol=self.child,version="2.3-kind")
        with self.assertRaises(ValueError):
            self.validate()

    def test_rejet_ancien_protocole_sur_ajout(self):
        self.new.append(dict(self.new[-1],attempt="test"))
        with self.assertRaises(ValueError):
            self.validate()

    def test_rejet_ajout_hors_voie(self):
        self.new.append(dict(self.new[0],attempt="test",protocol=self.child,version="2.3-kind"))
        with self.assertRaises(ValueError):
            self.validate()

    def test_refus_mutation_de_ligne_close(self):
        for rows in (self.main,self.supp,self.coverage,self.qual):
            item=next(r for r in rows if r["lane"]=="kindnet")
            key=next(iter(item))
            original=item[key]
            item[key]+="!"
            with self.assertRaises(ValueError):
                self.validate()
            item[key]=original


if __name__=="__main__":
    unittest.main()
