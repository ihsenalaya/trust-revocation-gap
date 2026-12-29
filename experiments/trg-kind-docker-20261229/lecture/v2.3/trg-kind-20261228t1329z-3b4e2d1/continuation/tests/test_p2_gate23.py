"""Offline gate tests. Temporary ledger, private replay inputs and lab boundary only."""
import copy
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import Mock, patch


def check(value, why):
    if not value:
        raise RuntimeError(why)


def save(path, *rows):
    path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))


def fingerprint(root):
    return {p.relative_to(root): hashlib.sha256(p.read_bytes()).digest() if p.is_file() else None
            for p in root.rglob("*")}


def isolated(root):
    """Use production runner, verifier, native outcome checks and live entry without lab imports."""
    tag = "_p2_gate23"
    pkg = ModuleType(tag)
    pkg.__path__ = [str(Path(__file__).resolve().parents[1] / "src")]
    sys.modules[tag] = pkg
    for name in ("p5", "p5_live", "p14", "p5_source", "status_join", "lab"):
        mod = ModuleType(tag+"."+name)
        setattr(pkg, name, mod)
        sys.modules[mod.__name__] = mod
    images = ModuleType("tools")
    images.p2_images = ModuleType("p2_images")
    sys.modules["tools"] = images
    lab = pkg.lab
    lab.ROOT, lab.J, lab.LANE, lab.ok = root, root/"logs/attempts.jsonl", "p2", check
    lab.KCFG = root/"not-a-config"
    lab.assert_journal = Mock()
    lab.verify_inputs = Mock()
    def forbidden(*args, **kwargs):
        raise AssertionError("lab or probe call during refusal")
    for name in ("run","log","preflight","identity","k","operator_identity","local","write"):
        setattr(lab, name, Mock(side_effect=forbidden))
    pkg.p5_source.make_server = Mock(side_effect=forbidden)
    pkg.status_join.for_attempt = lambda base, a: [dict(owner=a)]
    for name in ("p2_replay", "outcome", "p2_live", "runner"):
        importlib.import_module(tag+"."+name)
    pkg.p2_replay.ROOT = pkg.p2_live.ROOT = root
    lab.C = pkg.p2_replay.CAMPAIGN
    lab.NAME = pkg.p2_replay.NAME
    lab.CTX = "kind-" + lab.NAME
    # Substitute only the raw Kubernetes source. runner.replay still checks joined
    # links, overhead, archived vs recomputed rows and both native statuses.
    pkg.p2_replay.replay = Mock(side_effect=lambda path: json.loads((path/"p2.json").read_bytes()))
    return pkg


class Admission(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        for sub in ("pilots","raw","manifests","logs"):
            (root/sub).mkdir()
        modules = patch.dict(sys.modules, {})
        modules.start()
        self.addCleanup(modules.stop)
        self.pkg = isolated(root)
        self.runner, self.lab = self.pkg.runner, self.pkg.lab
        self.offline = self.pkg.p2_replay
        self.slots = self.pkg.p2.plan()
        self.plan = [dict(t, exp="p2", id=f"p2-plan-{t['trial']:02d}", workers=1) for t in self.slots]
        self.proto = dict(campaign=self.lab.C, stage="frozen", p2=self.plan)
        save(root/"protocol.yaml", self.proto)
        save(root/"manifests/p2-plan.jsonl", *self.slots)
        self.phase = hashlib.sha256((root/"protocol.yaml").read_bytes()).hexdigest()
        self.inherited = {}
        self.lab.expected_protocol = lambda r:self.inherited.get(r["attempt"], self.phase)
        self.rows = []
        self.sync()

    def sync(self):
        save(self.lab.J, *self.rows)

    def summary(self, n, attempt, status):
        trial = self.slots[n-1]
        control = trial["arm"] == "control"
        result = "CONTROL_OK" if control else "POLICY_BLOCK_OBSERVED"
        if status == "failed":
            result = "CONTROL_DISRUPTED" if control else "REACHABILITY_LOSS"
        if status == "censored":
            result = "NO_STABLE_LOSS_BY_HORIZON"
        observed = result == "POLICY_BLOCK_OBSERVED"
        flows = self.offline.FLOWS
        report = dict(arm=trial["arm"], placement=trial["placement"], status=result,
            pre=dict.fromkeys(flows, True), coverage=dict.fromkeys(flows, True),
            instrument={f:dict(n=240, errors=0, missing_rounds=0, counts=dict(OK=240)) for f in flows},
            attribution=dict(events=list("ABCDE"), verdicts=list("VWXYZ")) if observed else None,
            recovery={f:dict(event_id=f) for f in flows} if observed else None,
            policy=dict(uid="rule") if not control else None)
        if observed:
            report["instrument"]["target"]["counts"] = dict(OK=235, TIMEOUT=5)
        return dict(trial=trial, attempt=attempt, status=status, p2=result, report=report,
                    causal="control" if control else "confirmed" if observed else "indeterminate",
                    problems=[], wall_probe_bytes=1000, t0=[100,101],
                    visibility=dict(samples=1, forwarded_probes=5, dropped=0 if control else 5),
                    source=dict(before={"e":1}, after={"e":2}, chain={"request_id":"r"}))

    def append(self, n, status="ok", *, stage="pilot", retry=None, old=False, replayed=True,
               error="ValueError", modify=None):
        task = self.plan[n-1]
        ident = f"{len(self.rows)+1:012x}"
        attempt = f"{stage}-{task['id']}-{ident}"
        phase = self.phase if not old else "a"*64
        if old:
            self.inherited[attempt] = phase
        base = dict(stage=stage, campaign=self.lab.C, lane="p2", trial=task["id"], attempt=attempt)
        info = dict(base, plan=task, namespace="trg-"+ident, protocol=phase)
        self.rows.append(dict(info, tag="start", retry_of=retry))
        if status is not None:
            end = dict(info, tag="end", status=status)
            self.rows.append(end)
            if status == "invalid":
                end["error"] = error
            else:
                path = self.root/("pilots" if stage=="pilot" else "raw")/attempt
                (path/"source").mkdir(parents=True)
                (path/"source/public.raw").write_bytes(b"test")
                save(path/"source/access.jsonl",dict(event="read"))
                result = self.summary(n,attempt,status)
                if modify:
                    modify(result)
                save(path/"p2.json",result)
                save(self.root/"logs"/(attempt+"-result.jsonl"),result)
                save(self.root/"logs"/(attempt+"-joined.jsonl"),dict(links=[dict(owner=attempt)]))
                save(self.root/"logs"/(attempt+"-overhead.jsonl"),dict(cpu_self_s=0.1))
                if replayed:
                    self.rows.append(dict(base,tag="replayed"))
        self.sync()
        return attempt

    def request(self,n,stage="pilot"):
        done,_ = self.runner.validate(self.runner.journal())
        self.runner.prerequisites(stage,self.plan[n-1],done,self.proto,set())

    def refuses(self,n=4,stage="pilot"):
        before = fingerprint(self.root)
        with patch.object(self.runner, "invoke") as invoke:
            with self.assertRaises((ValueError,RuntimeError,OSError)):
                self.runner.launch(stage,[self.plan[n-1]])
            invoke.assert_not_called()
        for f in ("run","log","preflight","identity","k","operator_identity","local","write"):
            getattr(self.lab,f).assert_not_called()
        self.pkg.p5_source.make_server.assert_not_called()
        self.assertEqual(before, fingerprint(self.root))

    def closed(self,n,stage="pilot"):
        # Resuming the full plan skips closed cells. Explicitly opening the same
        # cell again must fail the gate, including when its outcome was adverse.
        before = fingerprint(self.root)
        with patch.object(self.runner, "invoke") as invoke:
            self.runner.launch(stage,[self.plan[n-1]])
            invoke.assert_not_called()
        with self.assertRaises((ValueError,RuntimeError)):
            self.request(n,stage)
        self.lab.run.assert_not_called()
        self.assertEqual(before, fingerprint(self.root))

    def live(self,n,stage,attempt):
        with patch.dict(os.environ, {"TRG_LANE":"p2"}):
            return self.pkg.p2_live.run(trial=self.plan[n-1],campaign=self.lab.C,attempt=attempt,
                namespace="trg-"+attempt[-12:],kubeconfig=str(self.lab.KCFG),context=self.lab.CTX,
                pilot=(stage=="pilot"))

    def test_missing_01_no_start_or_namespace(self):
        self.refuses()
        self.request(1)
        with self.assertRaises(ValueError):
            self.runner.invoke(self.plan[3],"pilot")
        self.lab.run.assert_not_called()

    def test_historical_technical_incident_through_all_40_cells(self):
        old = self.append(1,"invalid",old=True,error="ValueError")
        self.rows.append(dict(tag="incident", campaign=self.lab.C, stage="pilot",
                              trial=self.plan[0]["id"], lane="p2", error="ValueError",
                              frames=[["p2_replay.py","clocks",119]]))
        self.sync()
        prefix = self.lab.J.read_bytes()
        self.request(1)
        self.append(1,retry=old)
        self.request(4)
        self.append(4)
        for n in range(1,41):
            self.request(n,"main")
            self.append(n,stage="main")
        self.assertTrue(self.lab.J.read_bytes().startswith(prefix))
        self.closed(40,"main")
        self.closed(1)
        self.closed(4)
        self.assertEqual(len(self.runner.validate(self.runner.journal())[0]),42)

    def test_incomplete_01(self):
        self.append(1,None)
        self.refuses()

    def test_invalid_is_not_positive_and_only_linked_retry_can_proceed(self):
        previous = self.append(1,"invalid",old=True)
        self.refuses()
        self.request(1)
        self.append(1,retry=previous)
        self.request(4)
        self.rows[2]["retry_of"] = None
        self.sync()
        self.refuses()

    def test_invalid_without_incident(self):
        self.append(1,"invalid",error=None)
        self.refuses(1)

    def test_invalid_with_terminal_evidence(self):
        a = self.append(1,"invalid")
        save(self.root/"logs"/(a+"-result.jsonl"),self.summary(1,a,"failed"))
        self.refuses(1)

    def test_terminal_native_capture_before_manager_failure(self):
        a = self.append(1,"invalid",error="RuntimeError")
        raw = self.root/"pilots"/a
        raw.mkdir()
        save(raw/"p2.json",self.summary(1,a,"failed"))
        self.refuses(1)

    def test_terminal_failure_neither_qualifies_nor_reopens(self):
        self.append(1,"failed")
        self.refuses()
        self.closed(1)

    def test_terminal_censor_neither_qualifies_nor_reopens(self):
        self.append(1,"censored")
        self.refuses()
        self.closed(1)

    def test_successful_01_and_04_before_main(self):
        a = self.append(1)
        self.request(4)
        self.offline.replay.assert_called_once_with(self.root/"pilots"/a)
        self.refuses(1,"main")
        b = self.append(4)
        self.request(1,"main")
        self.assertEqual([x.args[0].name for x in self.offline.replay.call_args_list], [a,a,b])
        self.refuses(2,"main")
        self.append(1,"failed",stage="main")
        self.request(2,"main")
        self.closed(1,"main")

    def test_main_without_qualification(self):
        self.refuses(1,"main")

    def test_negative_pilot_failed(self):
        self.append(1)
        self.append(4,"failed")
        self.refuses(1,"main")
        self.closed(4)

    def test_out_of_order(self):
        self.append(4)
        self.append(1)
        self.refuses(1,"main")

    def test_cannot_mask_scientific_failure_as_technical(self):
        self.append(1,"invalid",error="failed")
        self.refuses(1)

    def test_orphan_receipt(self):
        self.append(1)
        self.rows.append(dict(self.rows[-1],attempt="pilot-p2-plan-01-000000000033"))
        self.sync()
        self.refuses()

    def test_duplicate_attempt(self):
        previous = self.append(1)
        self.append(1,retry=previous)
        self.refuses()

    def test_duplicate_end(self):
        self.append(1)
        self.rows.append(copy.deepcopy(self.rows[1]))
        self.sync()
        self.refuses()

    def test_duplicate_replay(self):
        self.append(1)
        self.rows.append(copy.deepcopy(self.rows[-1]))
        self.sync()
        self.refuses()

    def test_early_replay(self):
        self.append(1)
        self.rows[1], self.rows[2] = self.rows[2], self.rows[1]
        self.sync()
        self.refuses()

    def test_missing_replay(self):
        self.append(1,replayed=False)
        self.refuses()

    def test_other_campaign(self):
        self.append(1)
        self.rows[-1]["campaign"] = "foreign"
        self.sync()
        self.refuses()

    def test_historical_success_cannot_qualify_this_phase(self):
        self.append(1,old=True)
        self.refuses()

    def test_wrong_stage(self):
        self.append(1,stage="main")
        self.refuses()

    def test_wrong_lane(self):
        self.append(1)
        for row in self.rows:
            row["lane"] = "other"
        self.sync()
        self.refuses()

    def test_tampered_private_inputs(self):
        a = self.append(1)
        path = self.root/"pilots"/a/"p2.json"
        row = json.loads(path.read_bytes())
        row["visibility"]["samples"] += 1
        save(path,row)
        self.refuses()

    def test_tampered_join(self):
        a = self.append(1)
        save(self.root/"logs"/(a+"-joined.jsonl"),dict(links=[]))
        self.refuses()

    def test_missing_private_source(self):
        a = self.append(1)
        (self.root/"pilots"/a/"source/public.raw").unlink()
        self.refuses()

    def test_missing_or_unverifiable_replay(self):
        self.append(1)
        self.offline.replay.side_effect = ValueError("unverifiable")
        self.refuses()

    def test_five_distinct_verdicts_required(self):
        self.append(1,modify=lambda r:r["report"]["attribution"].update(verdicts=["one"]*5))
        self.refuses()

    def test_full_recovery_required(self):
        self.append(1,modify=lambda r:r["report"]["recovery"].update(witness_health=None))
        self.refuses()

    def test_non_attributed_success_refused(self):
        self.append(1,modify=lambda r:r.update(causal="indeterminate"))
        self.refuses()

    def test_unsubstantiated_control(self):
        self.append(1)
        self.append(4,modify=lambda r:r["visibility"].update(forwarded_probes=4))
        self.refuses(1,"main")

    def test_live_refuses_before_side_effects(self):
        self.append(1,"failed")
        current = self.append(4,None)
        before = fingerprint(self.root)
        with self.assertRaises(ValueError):
            self.live(4,"pilot",current)
        self.lab.operator_identity.assert_not_called()
        self.pkg.p5_source.make_server.assert_not_called()
        self.assertEqual(before, fingerprint(self.root))

    def test_live_requires_exact_pending_attempt(self):
        self.append(1)
        a = self.append(4,None)
        self.offline.require_admission("pilot",self.plan[3],current_attempt=a)
        with self.assertRaises(ValueError):
            self.live(4,"pilot",a[:-1]+"f")
        self.lab.operator_identity.assert_not_called()

    def test_invoke_and_launch_order(self):
        self.append(1)
        order = []
        native = self.offline.require_admission
        def admission(*args,**kwargs):
            native(*args,**kwargs)
            order.append("verified")
        def fake_run(task,stage,command):
            order.append("start")
            self.append(4,replayed=False)
        self.lab.run.side_effect = fake_run
        self.lab.preflight.side_effect = lambda:order.append("preflight")
        self.lab.log.side_effect = lambda tag,**kw:order.append(tag)
        with patch.object(self.offline,"require_admission",side_effect=admission):
            self.runner.launch("pilot",[self.plan[3]])
        self.assertEqual(order,["verified","preflight","verified","start","replayed"])


class NativePrivateReplay(unittest.TestCase):
    def test_signed_qualification_and_raw_event_tampering(self):
        # The existing private fixture supplies real signed test statements, all
        # four probe streams and local API, watch and Hubble observations.
        home = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp, patch.dict(sys.modules, {}), \
                patch.object(sys, "path", [str(home), *sys.path, str(home.parent/"runtime/deps")]):
            root = Path(tmp)
            for name in ("logs","manifests","pilots"):
                (root/name).mkdir()
            spec = importlib.util.spec_from_file_location("_p2_fixture23",home/"tests/test_p2_live.py")
            fx = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(fx)
            from src import runner, p2_replay, lab, status_join
            plan = [dict(t,exp="p2",id=f"p2-plan-{t['trial']:02d}",workers=1)
                    for t in fx.p2.plan()]
            save(root/"manifests/p2-plan.jsonl",*fx.p2.plan())
            proto = dict(stage="frozen", campaign=lab.C, p2=plan)
            save(root/"protocol.yaml",proto)
            pin = hashlib.sha256((root/"protocol.yaml").read_bytes()).hexdigest()
            ledger = root/"logs/attempts.jsonl"
            def fixture_dict(*args, **kw):
                # The older test uses "p2-01". Generate the frozen task ID before
                # any synthetic object, signature or access record is produced.
                if kw.get("exp") == "p2" and "id" in kw:
                    kw["id"] = plan[args[0]["trial"]-1]["id"]
                return dict(*args, **kw)
            with patch.object(fx, "dict", fixture_dict, create=True), \
                    patch.object(p2_replay, "ROOT", root), patch.object(runner,"ROOT",root), \
                    patch.multiple(lab, ROOT=root, J=ledger, LANE="p2", assert_journal=lambda raw:None,
                                   expected_protocol=lambda row: pin):
                rows = []
                for n in (1,4):
                    directory,trial = fx.fixture(root,n)
                    result = p2_replay.replay(directory)
                    self.assertEqual(result["status"],"ok")
                    a = directory.name
                    save(root/"logs"/(a+"-result.jsonl"),result)
                    save(root/"logs"/(a+"-joined.jsonl"),dict(links=status_join.for_attempt(root,a)))
                    save(root/"logs"/(a+"-overhead.jsonl"),dict(cpu_self_s=0.1))
                    base = dict(stage="pilot",lane="p2",campaign=lab.C,attempt=a,trial=trial["id"])
                    details = dict(base,protocol=pin,namespace=fx.NAMESPACE,plan=trial)
                    rows.extend([dict(details,tag="start",retry_of=None), dict(details,tag="end",status="ok"),
                                 dict(base,tag="replayed")])
                    save(ledger,*rows)
                    done,_ = runner.validate(rows)
                    if n == 1:
                        runner.prerequisites("pilot",plan[3],done,proto,set())
                        source = directory/"cilium.jsonl"
                    else:
                        runner.prerequisites("main",plan[0],done,proto,set())
                data = p2_replay.records(source)
                data[-1]["flows"] = []
                save(source,*data)
                with patch.object(lab,"run") as run, patch.object(lab,"preflight") as preflight:
                    with self.assertRaises((ValueError,RuntimeError)):
                        runner.launch("main",[plan[0]])
                    run.assert_not_called()
                    preflight.assert_not_called()


if __name__ == "__main__":
    unittest.main()
