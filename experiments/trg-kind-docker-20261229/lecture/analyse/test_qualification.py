#!/usr/bin/env python3
"""Qualification P2 sur copies temporaires, sans écriture sur les mesures publiées."""
import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
spec = importlib.util.spec_from_file_location("qualification", HERE / "qualification.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
NS = 10**9
REF = "f754198b9050a893e38096d2d3a8cbddf5aa28c00997b35c4419a1a1ce8ffd82"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def save(path, obj):
    path.write_text(json.dumps(obj, sort_keys=True) + "\n", encoding="utf-8")


def entry(folder, name):
    return dict(id=name, directory="." if name == "historique" else name,
                receipt_sha256=digest((folder / "recu.json").read_bytes()),
                samples_sha256=digest((folder / "releves.csv").read_bytes()))


class Qualification(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="test-horloge-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "result"
        self.src = self.root / "export/prequalification"
        self.src.mkdir(parents=True)
        for f in ("recu.json", "releves.csv", "charge-avant.json", "charge-apres.json",
                  "host-avant.json", "host-apres.json"):
            shutil.copyfile(ROOT / "export/prequalification" / f, self.src / f)
        for f in ("checks/horloges-relatives.csv", "analyse/requalifier-p2.sh"):
            dst = self.root / f
            dst.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / f, dst)
        for f, lines in (("export/p2/attempts.jsonl",1), ("synthese/p2/attempts.csv",2)):
            dst = self.root / f
            dst.parent.mkdir(parents=True)
            with (ROOT / f).open(encoding="utf-8") as file:
                dst.write_text("".join(next(file) for _ in range(lines)), encoding="utf-8")
        (self.src / "s01").mkdir()
        for f in ("recu.json", "releves.csv"):
            shutil.copyfile(ROOT / "export/prequalification/s01" / f, self.src / "s01" / f)
        records = [entry(self.src, "historique"), entry(self.src / "s01", "s01")]
        self.registry = dict(schema="p2-prequalification/1", sessions=records,
                             new_session_unavailable="test_unavailable")
        size = q.read(self.src / "s01/recu.json")["journal_before_bytes"]
        self.journal = dict(schema="p2-journal/1", prefix_verified=True, stable_under_lock=True,
                            reference_sha256=REF, final_sha256=REF, reference_bytes=size,
                            final_bytes=size, sessions=[dict(id=row["id"], before_sha256=REF,
                            after_sha256=REF, before_bytes=size, after_bytes=size,
                            receipt_sha256=row["receipt_sha256"],
                            entered_collect=False, attempts=[]) for row in records])
        self.launcher = self.root / "analyse/requalifier-p2-23.sh"
        self.launcher.write_bytes(b"synthetic launcher v2.3")
        self.protocol = digest(b"synthetic protocol v2.3")
        link = patch.object(q, "authorized", return_value=self.protocol)
        self.authorized = link.start()
        self.addCleanup(link.stop)

    def publish(self):
        save(self.src / "sessions.json", self.registry)
        save(self.root / "checks/journal.json", self.journal)

    def rejected(self):
        self.publish()
        with self.assertRaises((ValueError, KeyError, TypeError, OSError)):
            q.replay(self.src, self.out)
        self.assertFalse(self.out.exists())

    def add(self, span=5_000_000, rc=None, entered=None):
        """Échantillons construits sur une grille exacte, exclusivement dans le dossier temporaire."""
        index = len(self.registry["sessions"])
        name = f"s{index:02d}"
        folder = self.src / name
        folder.mkdir()
        t = 1_798_540_000 * NS + index * 200 * NS
        with (folder / "releves.csv").open("w", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(q.FIELDS)
            for i in range(481):
                lo = span - 10 if i == 241 else 0
                writer.writerow((i, t + i * 250_000_000 + lo, lo, lo + 10))
        before, size = self.journal["final_sha256"], self.journal["final_bytes"]
        ok = span <= 5_000_000
        r = dict(id=name, utc_start=q.at(t), utc_end=q.at(t + 121 * NS),
                 campaign=q.CAMPAIGN, protocol=self.protocol, source="tsc", source_after="tsc",
                 step="prequalification", received_span_ns=span, accepted=ok,
                 reason="accepted" if ok else "span_exceeded",
                 entered_collect=ok if entered is None else entered,
                 rc=(0 if ok else 75) if rc is None else rc,
                 launcher_sha256=digest(self.launcher.read_bytes()),
                 measurement_sha256=digest(("test-" + name).encode()), log_sha256=digest(name.encode()),
                 samples_sha256=digest((folder / "releves.csv").read_bytes()),
                 journal_measured=before, journal_before=before, journal_after=before,
                 journal_before_bytes=size, journal_after_bytes=size)
        save(folder / "recu.json", r)
        self.registry["sessions"].append(entry(folder, name))
        self.registry["new_session_unavailable"] = None
        self.journal["sessions"].append(dict(id=name, before_sha256=before, after_sha256=before,
                                             before_bytes=size, after_bytes=size,
                                             receipt_sha256=self.registry["sessions"][-1]["receipt_sha256"],
                                             entered_collect=r["entered_collect"], attempts=[]))
        return folder

    def change(self, folder, **updates):
        path = folder / "recu.json"
        obj = json.loads(path.read_text())
        obj["samples_sha256"] = digest((folder / "releves.csv").read_bytes())
        obj.update(updates)
        save(path, obj)
        n = int(folder.name[1:])
        self.registry["sessions"][n] = entry(folder, folder.name)
        self.journal["sessions"][n]["receipt_sha256"] = self.registry["sessions"][n]["receipt_sha256"]

    def add_attempt(self, folder):
        # Exercer uniquement la liaison et la continuité d’horloge de la tentative.
        sha = digest(b"synthetic addition for linkage tests")
        size = self.journal["final_bytes"] + 400
        self.journal.update(final_sha256=sha, final_bytes=size)
        self.change(folder, journal_after=sha, journal_after_bytes=size)
        self.journal["sessions"][-1].update(after_sha256=sha, after_bytes=size, attempts=[
            dict(alias="A000002", stage="pilot", trial=1, status="invalid")])
        row = dict(id="A000002", stage="pilot", trial=1, private=dict(status="invalid"),
                   clock_id="C000001", epoch=dict(utc_ns=0,mono_ns=0),
                   probes=[dict(clock_id="C000001", start_utc_ns=5_000_001, end_utc_ns=5_000_101,
                                start_mono_ns=0, end_mono_ns=100, utc_resolution_ns=1)])
        self.journal["sessions"][-1]["attempts"][0]["observation_sha256"] = digest(
            json.dumps(row, sort_keys=True, separators=(",", ":")).encode())
        with (self.root / "export/p2/attempts.jsonl").open("a") as out:
            out.write(json.dumps(row) + "\n")
        target = self.root / "synthese/p2/attempts.csv"
        with target.open() as inp:
            columns = next(csv.reader(inp))
        with target.open("a",newline="") as out:
            csv.DictWriter(out, fieldnames=columns).writerow(dict(
                id="A000002",stage="pilot",trial=1,status="invalid",clock_limit_ns=5_000_000,
                clock_span_ns=5_000_001,clock_valid=False))

    def test_refus_historique_sans_session_nouvelle(self):
        self.publish()
        q.replay(self.src, self.out)
        row = json.loads((self.out / "sessions.json").read_text())
        self.assertEqual(row["new_session_unavailable"], "test_unavailable")
        self.assertEqual(len(row["sessions"]), 2)
        self.authorized.assert_not_called()
        second = row["sessions"][1]
        self.assertEqual((second["id"], second["shell_exit"], second["passed"],
                          second["max_offset_span_ns"]), ("s01", 75, False, 8_576_486))
        old = row["sessions"][0]
        self.assertEqual((old["id"],old["shell_exit"],old["passed"],old["max_offset_span_ns"]),
                         ("historique",75,False,105_736_007))
        for file in ("controle.json","horloge.svg","s01/controle.json","s01/horloge.svg"):
            self.assertEqual((self.out / file).read_bytes(),
                             (ROOT / "synthese/prequalification" / file).read_bytes())
        with (self.out / "temporalite.csv").open() as fp:
            incident = next(csv.DictReader(fp))
        self.assertEqual(incident["clock_span_ns"], "49619590")
        self.assertEqual(incident["session"], "incident_initial")

    def test_deux_seuils_toutes_les_sessions(self):
        self.add(5_000_000)
        self.add(5_000_001)
        self.publish()
        q.replay(self.src, self.out)
        with (self.out / "sessions.csv").open() as fp:
            rows = list(csv.DictReader(fp))
        self.assertEqual([r["passed"] for r in rows], ["False","False","True","False"])
        self.assertEqual([r["max_offset_span_ns"] for r in rows[2:]], ["5000000","5000001"])
        for r in rows[1:]:
            chart = ET.parse(self.out / r["graph"])
            curve = chart.find(".//{http://www.w3.org/2000/svg}polyline")
            self.assertEqual(len(curve.get("points").split()), 481)

    def test_arret_apres_acceptation_meme_code_75(self):
        self.add(rc=75, entered=True)
        self.add(rc=4, entered=False)
        self.publish()
        rows = q.review(self.src)[0]
        self.authorized.assert_called_once_with(self.root)
        self.assertTrue(all(x["row"]["passed"] for x in rows[2:]))
        self.assertEqual([x["row"]["shell_exit"] for x in rows], [75,75,75,4])

    def test_temporalite_du_pilote_recalculee_apres_acceptation(self):
        folder = self.add(rc=5)
        self.add_attempt(folder)
        self.publish()
        rows = q.review(self.src)[1]
        self.assertEqual(rows[1]["session"], "s02")
        self.assertFalse(rows[1]["clock_valid"])

    def test_temporalite_du_pilote_falsifiee(self):
        self.add_attempt(self.add())
        path = self.root / "synthese/p2/attempts.csv"
        path.write_text(path.read_text().replace("5000001","5000000"))
        self.rejected()

    def test_absence_de_lanceur_23_quand_aucune_session(self):
        self.launcher.unlink()
        self.publish()
        self.assertEqual(len(q.review(self.src)[0]), 2)
        self.authorized.assert_not_called()

    def test_deuxieme_refus_supprime(self):
        self.registry["sessions"].pop()
        self.journal["sessions"].pop()
        shutil.rmtree(self.src / "s01")
        self.rejected()

    def test_deuxieme_refus_modifie_empreintes_recalculees(self):
        self.change(self.src / "s01", log_sha256=digest(b"altered"))
        self.rejected()

    def test_s02_reutilise_ancien_protocole(self):
        self.change(self.add(), protocol=q.PROTOCOL)
        self.rejected()

    def test_s02_reutilise_ancien_lanceur(self):
        self.change(self.add(), launcher_sha256=q.sha(self.root / "analyse/requalifier-p2.sh"))
        self.rejected()

    def test_s03_reutilise_ancien_protocole(self):
        self.add()
        self.change(self.add(), protocol=q.PROTOCOL)
        self.rejected()

    def test_lanceur_historique_remplace(self):
        (self.root / "analyse/requalifier-p2.sh").write_bytes(self.launcher.read_bytes())
        self.rejected()

    def test_lanceur_actuel_indisponible(self):
        self.add()
        self.launcher.unlink()
        self.rejected()

    def test_filiation_refusee(self):
        self.add()
        self.authorized.side_effect = ValueError("filiation")
        self.rejected()
        self.authorized.assert_called_once_with(self.root)

    def test_filiation_ne_correspond_pas_au_recu(self):
        self.add()
        self.authorized.return_value = digest(b"different")
        self.rejected()

    def test_sortie_75_apres_acceptation_sans_entree(self):
        self.add(rc=75, entered=False)
        self.publish()
        r = q.review(self.src)[0][-1]["row"]
        self.assertEqual((r["passed"], r["entered_collect"], r["shell_exit"]), (True, False, 75))

    def test_absence_contradictoire(self):
        self.add()
        self.registry["new_session_unavailable"] = "test_unavailable"
        self.rejected()

    def test_absence_sans_motif(self):
        self.registry["new_session_unavailable"] = None
        self.rejected()

    def test_empreinte_sur_fichier_modifie(self):
        folder = self.add()
        with (folder / "releves.csv").open("a") as out:
            out.write("\n")
        self.rejected()

    def test_refus_historique_altere_meme_si_empreinte_recalculee(self):
        p = self.src / "recu.json"
        save(p, dict(json.loads(p.read_bytes()), rc=0))
        self.registry["sessions"][0] = entry(self.src,"historique")
        self.rejected()

    def test_recu_absent(self):
        (self.add() / "recu.json").unlink()
        self.rejected()

    def test_mesure_absente_et_empreintes_recalculees(self):
        folder = self.add()
        p = folder / "releves.csv"
        p.write_text("\n".join(p.read_text().splitlines()[:-1]) + "\n")
        self.change(folder)
        self.rejected()

    def test_index_duplique(self):
        folder = self.add()
        p = folder / "releves.csv"
        p.write_text(p.read_text().replace("\n240,", "\n239,"))
        self.change(folder)
        self.rejected()

    def test_doublon(self):
        self.add()
        self.registry["sessions"].append(self.registry["sessions"][-1])
        self.rejected()

    def test_ordre_inverse(self):
        self.add()
        self.add()
        self.registry["sessions"][1:] = self.registry["sessions"][1:][::-1]
        self.rejected()

    def test_mauvaise_cadence_avec_duree_correcte(self):
        folder = self.add()
        p = folder / "releves.csv"
        lines = p.read_text().splitlines()
        pieces = lines[101].split(",")
        pieces[1] = str(int(pieces[1]) + 126_000_000)
        lines[101] = ",".join(pieces)
        p.write_text("\n".join(lines) + "\n")
        self.change(folder)
        self.rejected()

    def test_source_modifiee(self):
        self.change(self.add(), source_after="different")
        self.rejected()

    def test_campagne_modifiee(self):
        self.change(self.add(), campaign="alternative")
        self.rejected()

    def test_prefixe_non_verifie(self):
        self.journal["prefix_verified"] = False
        self.rejected()

    def test_recu_du_journal_substitue(self):
        self.add()
        self.journal["sessions"][-1]["receipt_sha256"] = self.journal["sessions"][0]["receipt_sha256"]
        self.rejected()

    def test_collecte_contradictoire(self):
        self.add(5_000_001)
        self.journal["sessions"][-1]["entered_collect"] = True
        self.rejected()

    def test_donnees_de_tentative_substituees(self):
        self.add_attempt(self.add())
        self.journal["sessions"][-1]["attempts"][0]["observation_sha256"] = digest(b"other")
        self.rejected()

    def test_journal_altere(self):
        self.add()
        self.journal["sessions"][-1]["after_sha256"] = digest(b"other")
        self.rejected()

    def test_journal_modifie_pendant_les_lectures(self):
        self.change(self.add(), journal_measured=digest(b"other"))
        self.rejected()

    def test_code_75_ne_suffit_pas(self):
        self.change(self.add(rc=75,entered=False), accepted=False, reason="span_exceeded")
        self.rejected()

    def test_collecte_apres_refus(self):
        self.add(5_000_001, entered=True)
        self.rejected()

    def test_essai_cache_apres_refus(self):
        self.add_attempt(self.add(5_000_001))
        self.rejected()


if __name__ == "__main__":
    unittest.main()
