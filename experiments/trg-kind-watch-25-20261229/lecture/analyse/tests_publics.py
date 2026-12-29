"""Rejeu public hors ligne. Les tests de référence exécutent leur propre lanceur."""
import hashlib
import io
import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import patch
from zipfile import ZipFile


BASE = Path(__file__).resolve().parents[1]
C = "trg-kind-20261228t1329z-3b4e2d1"
ARCHIVE = BASE / "reference/controle-trg-kind-cilium-24.zip"
SHA24 = "9ac7cd9fbc02bb7a28a5f4d5ea8a67218522876bf7d3b442771b52f02f0011b9"


def published_phase():
    # Un dossier d’acquisition incomplet est une erreur, sans repli silencieux.
    phase = BASE / "phase/acquisition"
    return phase if phase.exists() else BASE / "phase/instrument"


OVERLAY = published_phase() / "continuation"


def module(name, file):
    spec = importlib.util.spec_from_file_location(name, file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def check_reference(root):
    subprocess.run(["sha256sum", "-c", "--quiet", "SHA256SUMS"], cwd=root, check=True)


def reference(dest):
    if (hashlib.sha256(ARCHIVE.read_bytes()).hexdigest() != SHA24 or
            Path(str(ARCHIVE)+".sha256").read_text().split() != [SHA24, ARCHIVE.name]):
        raise ValueError("archive 2.4 différente")
    dest.mkdir()
    with ZipFile(ARCHIVE) as archive:
        archive.extractall(dest)
    check_reference(dest)


def native(ref, target, private=None):
    """Réassembler uniquement en espace temporaire les couches 2.3, 2.4 et 2.5."""
    previous = module("reference24", ref / "analyse/tests_publics.py")
    d6 = target.parent / "d6"
    previous.reference(d6)
    shutil.copytree(d6 / "v2.3" / C / "continuation", target)
    shutil.copytree(ref / "phase/acquisition/continuation", target, dirs_exist_ok=True)
    overlay = private or OVERLAY
    for name in ("lab", "p2_replay", "watch25", "gate24"):
        if not (overlay / "src" / (name+".py")).is_file():
            raise ValueError("module 2.5 manquant " + name)
    if private is None:
        shutil.copytree(OVERLAY, target, dirs_exist_ok=True)
    else:
        published = BASE / "phase" / private.parent.parent.name / "continuation"
        for name in ("watch25", "gate24", "lab", "runner", "binding24",
                     "p2_replay", "p2_evidence", "p2_live"):
            file = Path("src")/(name+".py")
            if (published/file).is_file() and (published/file).read_bytes() != (private/file).read_bytes():
                raise ValueError("sources publiques et privées différentes " + name)
            shutil.copyfile(private/file, target/file)


def run(root, script, *, prior=False):
    p = subprocess.run([sys.executable, "-I", "-B", script], cwd=root, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if p.returncode:
        print(p.stdout[-2000:], file=sys.stderr)
        raise ValueError("échec de " + script)
    if prior:
        # Le lanceur 2.4 capture lui-même les sorties des suites imbriquées.
        totals = re.findall(r"^(\d+) tests historiques \+ (\d+) complémentaires = (\d+)$",
                            p.stdout, re.MULTILINE)
        if totals != [("279", "145", "424")]:
            raise ValueError("décompte des 424 tests de référence absent ou différent")
        print("Référence 2.4 vérifiée, 424 tests", flush=True)
        return 424
    counts = re.findall(r"^Ran (\d+) tests? in ", p.stdout, re.MULTILINE)
    if len(counts) != 1 or int(counts[0]) <= 0 or not re.search(r"^OK$", p.stdout, re.MULTILINE):
        raise ValueError("suite incomplète " + script)
    print(script, counts[0], flush=True)
    return int(counts[0])


def binding_tests(target):
    """Conserver les tests de liaison intacts et utiliser la fonction clocks native."""
    with patch.object(sys, "path", [str(target), *sys.path]), patch.dict(sys.modules, {}):
        # Aucun de ces tests ne lit ni ne signe des documents de confiance.
        sys.modules["src.p5_source"] = ModuleType("src.p5_source")
        tests = module("native_binding", target / "tests/test_binding24.py")
        replay = tests.p2_replay
        if Path(replay.__file__).resolve() != target / "src/p2_replay.py":
            raise ValueError("origine du rejeu natif")

        class Clock(unittest.TestCase):
            def check(self, delta):
                meta = dict(attempt="a", clock_id="k", epoch=dict(utc_ns=1, mono_ns=1))
                row = dict(campaign=replay.CAMPAIGN, attempt="a", status="TIMEOUT",
                           clock_id="k", node="n", start_utc_ns=1+delta, start_mono_ns=1)
                return replay.clocks([row], meta)

            def test_limit(self):
                self.assertEqual(self.check(5_000_000), {"n":[0,0]})

            def test_over_limit(self):
                with self.assertRaisesRegex(ValueError, "unverified clock continuity"):
                    self.check(5_000_001)

        suite = unittest.defaultTestLoader.loadTestsFromModule(tests)
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(Clock))
        report = io.StringIO()
        result = unittest.TextTestRunner(stream=report).run(suite)
        if not result.wasSuccessful() or result.skipped or result.testsRun != 24:
            print(report.getvalue(), file=sys.stderr)
            raise ValueError("suite native de liaison ou d’horloge incomplète")
        print("Liaison native et horloge",result.testsRun,flush=True)
        return result.testsRun


def main():
    if sys.version_info < (3, 11):
        raise SystemExit("Le lanceur historique utilise hashlib.file_digest. Employer Python 3.11 ou 3.12.")
    with tempfile.TemporaryDirectory(prefix="verification25-") as tmp:
        ref, target = Path(tmp)/"ref", Path(tmp)/"native"
        reference(ref)
        prior = run(ref, "analyse/tests_publics.py", prior=True)
        check_reference(ref)
        native(ref, target)
        print("Sources 2.5 vérifiées sur la phase",OVERLAY.parent.name,flush=True)
        native_count = binding_tests(target)
        counts = {}
        for script in ("analyse/test_gate25.py", "analyse/test_watch25.py",
                       "analyse/liaison/test_liaison.py", "analyse/flux/test_flux.py",
                       "diagnostic/test_publier.py", "analyse/test_points.py", "analyse/test_incident.py"):
            counts[script] = run(BASE, script)
        check_reference(ref)
        print(f"Référence 2.4 — {prior} réussites. Vérifications sur 2.5 — {native_count+sum(counts.values())} réussites. Suites recouvrantes.")


if __name__ == "__main__":
    main()
