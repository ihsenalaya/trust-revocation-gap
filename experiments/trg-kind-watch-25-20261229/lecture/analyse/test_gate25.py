"""Adaptateur hors ligne des scénarios de la porte d'admission 2.3 à la phase 2.5.

Sans argument, le ZIP authentifié fournit les 35 tests Admission. Le chemin optionnel
de la continuation privée fournit en plus les trois pièces nécessaires au 36e test
NativePrivateReplay, dont la source de signature. Tous les cas sont synthétiques.
Les tests d'origine et le code d'acquisition sont seulement copiés et importés.
"""
import argparse
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HOME = Path(__file__).resolve().parents[1]
VERSION = "2.5-kind"
C = "trg-kind-20261228t1329z-3b4e2d1"
PRIVATE = {
    "tests/test_p2_live.py": "ab89bb804752f23dc8dd088e535d0acf359ee6e3ba23724c5a3a2cc0bdbb031b",
    "work/scripts/phase10/evidence_source.py": "b9afc7df4540c9e06fd6031045ae924a9547689885bdbfb77aa20b0b50374bd0",
    "manifests/p2-images.json": "4097ae0c68ec79729f5f1bc1eeba0cb3a26ff277e1a5ca59916eb8d64ca57281",
}


def module(name, file):
    spec = importlib.util.spec_from_file_location(name, file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def json_line(*rows):
    return b"".join(json.dumps(r, separators=(",", ":")).encode()+b"\n" for r in rows)


# La phase antérieure est scellée et exclue par le véritable filtre phase_rows.
# Son succès synthétique ne doit jamais permettre le pilote 04.
PREFIX23 = json_line(*(dict(tag="incident", campaign=C, index=i)
                       for i in range(1301)))
PREVIOUS = PREFIX23 + json_line(*(dict(tag=tag, campaign=C, lane="p2", stage="pilot",
    trial="p2-plan-01", attempt="archived", status="ok", protocol="a"*64,
    version="2.4-kind", phase="acquisition") for tag in ("start", "end", "replayed")))


class Sandbox:
    """Un arbre par scénario avec les emplacements relatifs de la phase courante."""
    def __init__(self):
        self.base = tempfile.TemporaryDirectory(prefix="gate25-")
        root = Path(self.base.name) / "acquisition" / C / "continuation"
        root.mkdir(parents=True)
        self.name = str(root)

    def cleanup(self):
        self.base.cleanup()

    def __enter__(self):
        return self.name

    def __exit__(self, *exc):
        self.cleanup()


def prepare_protocol(root, proto):
    instrument = root.parents[2] / "instrument" / C
    logs = instrument / "continuation/logs"
    logs.mkdir(parents=True)
    spec, ledger = instrument / "protocol.yaml", logs / "attempts.jsonl"
    spec.write_bytes(json_line(dict(version=VERSION, amendment=dict(phase="instrument"))))
    ledger.write_bytes(json_line(dict(tag="replayed", phase="instrument", trial="p2-plan-01")))
    plans = root.parent / "plans"
    plans.mkdir()
    for v in ("2.1", "2.2"):
        (plans / f"lineage-{v}.json").write_bytes(json_line(dict(attempts=[])))
    gate = plans / "qualified-instrument.json"
    gate.write_bytes(json_line(dict(instrument=digest(spec), journal=digest(ledger),
        qualified=True, observed="POLICY_BLOCK_OBSERVED", recovery=True,
        negative_checks=10, public_match=True, verdicts=5,
        eight_watches=8, active_verified=True)))
    proto.update(version=VERSION, amendment=dict(phase="acquisition", instrumental_gate=digest(gate)))


def phase_functions(lab, src):
    """Charger les fonctions pures de la version courante, avec préfixes de test."""
    wanted = {"phase_rows", "expected_protocol", "assert_journal"}
    nodes = [n for n in ast.parse(src.read_text()).body
             if isinstance(n, ast.FunctionDef) and n.name in wanted]
    if {n.name for n in nodes} != wanted:
        raise ValueError("contrat du filtre de phase")
    scope = dict(ROOT=lab.ROOT, C=C, json=json, hashlib=hashlib, ok=lab.ok,
                 PRIOR_SHA="b"*64, SHA22="c"*64, SHA23="d"*64, SHA24="a"*64,
                 J24=hashlib.sha256(PREVIOUS).hexdigest(),
                 prefix=lambda: b"", prefix22=lambda: b"", prefix23=lambda: PREFIX23,
                 prefix24=lambda: PREVIOUS)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(src), "exec"), scope)
    for name in wanted:
        setattr(lab, name, scope[name])


def adapt(legacy):
    legacy.tempfile = SimpleNamespace(TemporaryDirectory=Sandbox)
    save = legacy.save

    def write(path, *rows):
        if path.name == "protocol.yaml":
            prepare_protocol(path.parent, rows[0])
        if path.name == "attempts.jsonl":
            rows = [dict({"version": VERSION, "phase": "acquisition"}, **r) for r in rows]
            path.write_bytes(PREVIOUS + json_line(*rows))
        else:
            save(path, *rows)
    legacy.save = write

    class Admission(legacy.Admission):
        def setUp(self):
            super().setUp()
            phase_functions(self.lab, Path(legacy.__file__).parents[1] / "src/lab.py")
            self.assertEqual(self.runner.journal(), [])

        def append(self, n, status="ok", **kw):
            # En 2.5, la reprise technique n'est possible qu'au sein de la phase.
            # L'ancien incident des deux scénarios de reprise devient donc local.
            if kw.get("old") and status == "invalid":
                kw["old"] = False
            return super().append(n, status, **kw)

        def live(self, n, stage, attempt):
            # L'admission d'horloge suppose des verrous réels. Ici on vérifie
            # la porte d'ordre des pilotes immédiatement après cette admission.
            gate = importlib.import_module(self.pkg.__name__ + ".gate24")
            with patch.object(gate, "admitted") as clock, patch.object(
                    self.offline, "require_admission", wraps=self.offline.require_admission) as order:
                try:
                    return super().live(n, stage, attempt)
                finally:
                    clock.assert_called_once_with()
                    order.assert_called_once_with(stage, self.plan[n-1], current_attempt=attempt)
    return Admission


def tamper_checks(admission):
    class Phase(admission):
        def test_bad_instrument_pin(self):
            path = self.root.parent / "plans/qualified-instrument.json"
            path.write_bytes(path.read_bytes()+b" ")
            self.refuses(1)

        def test_foreign_phase_receipt(self):
            self.append(1)
            self.rows[-1]["phase"] = "instrument"
            self.sync()
            self.refuses()

        def test_no_retry_of_previous_phase(self):
            self.append(1, retry="archived")
            self.refuses()

        def test_changed_preceding_journal(self):
            self.lab.J.write_bytes(PREVIOUS.split(b"\n",1)[1])
            self.refuses(1)

        def test_old_version_in_new_phase(self):
            self.append(1)
            self.rows[-1]["version"] = "2.4-kind"
            self.sync()
            self.refuses()

        def rewrite_instrument_gate(self, **changes):
            path = self.root.parent / "plans/qualified-instrument.json"
            record = json.loads(path.read_bytes())
            record.update(changes)
            path.write_bytes(json_line(record))
            self.proto["amendment"]["instrumental_gate"] = digest(path)
            (self.root / "protocol.yaml").write_bytes(json_line(self.proto))

        def test_only_seven_watches(self):
            self.rewrite_instrument_gate(eight_watches=7)
            self.refuses(1)

        def test_missing_active_check(self):
            self.rewrite_instrument_gate(active_verified=False)
            self.refuses(1)

    # Ces tests complètent les cas hérités sans les compter deux fois.
    return unittest.TestSuite(Phase(k) for k in Phase.__dict__ if k.startswith("test_"))


def activate_private(legacy, target, private):
    """Adapter la fabrique de données sans remplacer le test signé ni le rejeu."""
    sys.path.append(str(private.parent / "runtime/deps"))
    adapter = module("_adapt_live", HOME / "analyse/test_live25.py")

    def fixture_spec(name, path):
        if name != "_p2_fixture23" or path != target / "tests/test_p2_live.py":
            raise ValueError("fixture inattendue")
        spec = importlib.util.spec_from_file_location(name, path)
        original = spec.loader.exec_module

        def load(fx):
            original(fx)
            binding = adapter.module(target, "test_binding24")
            # Le test hérité neutralise lui-même assert_journal, à l'exception
            # du filtre de phase qui doit ici consommer notre préfixe local.
            fx.live.lab.prefix24 = lambda: PREVIOUS
            make = fx.fixture

            def fixture(*args, **kwargs):
                directory, trial = make(*args, **kwargs)
                adapter.adapt(fx, binding, directory)
                return directory, trial
            fx.fixture = fixture
        spec.loader.exec_module = load
        return spec

    legacy.importlib = SimpleNamespace(import_module=importlib.import_module,
        util=SimpleNamespace(module_from_spec=importlib.util.module_from_spec,
                             spec_from_file_location=fixture_spec))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("continuation", type=Path, nargs="?")
    private = parser.parse_args().continuation
    if private is not None:
        private = private.resolve(strict=True)
        if (private.name != "continuation" or private.parent.name != C or
                private.parent.parent.name not in ("instrument", "acquisition")):
            parser.error("Dossier privé de continuation 2.5 attendu")
    public = module("tests_publics", HOME / "analyse/tests_publics.py")
    with tempfile.TemporaryDirectory() as tmp:
        ref, target = Path(tmp)/"ref", Path(tmp)/"native"
        public.reference(ref)
        public.native(ref, target, private=private)
        print("Sources de la phase",private.parent.parent.name if private else public.OVERLAY.parent.name,flush=True)
        if private:
            for name, pin in PRIVATE.items():
                source = private / name
                if digest(source) != pin:
                    raise ValueError("fixture privée différente")
                (target/name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target/name)
        legacy = module("_inherited", target/"tests/test_p2_gate23.py")
        admission = adapt(legacy)
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(admission)
        expected = 35
        if private:
            activate_private(legacy, target, private)
            suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(legacy.NativePrivateReplay))
            expected += 1
        if suite.countTestCases() != expected:
            raise ValueError("nombre de scénarios hérités différent")
        suite.addTests(tamper_checks(admission))
        print(f"{expected} scénarios hérités et 7 contrôles 2.5, "
              + ("avec" if private else "sans") + " fixture signée privée", flush=True)
        with patch.dict(os.environ, TRG_LANE="p2"), \
                patch.object(subprocess, "Popen", side_effect=AssertionError("commande externe")), \
                patch.object(socket, "socket", side_effect=AssertionError("communication externe")):
            result = unittest.TextTestRunner().run(suite)
        if not result.wasSuccessful() or result.skipped or result.testsRun != expected+7:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
