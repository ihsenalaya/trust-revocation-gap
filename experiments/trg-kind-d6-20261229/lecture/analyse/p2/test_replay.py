#!/usr/bin/env python3
"""Tests sur copies jetables. Les cas synthétiques ne sont jamais des résultats d’expérience."""
import copy
import csv
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("public_p2", Path(__file__).with_name("replay.py"))
api = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(api)
EXPORT = Path(__file__).resolve().parents[2] / "export" / "p2"
NS = 1_000_000_000
MS = 1_000_000


def ident(kind, n):
    return f"{kind}{n:06d}"


def artificial(control=False, indirect=False, stage="pilot", trial=None, number=None):
    """Traces de test à génération déterministe, zéro accès aux ressources d’origine."""
    trial = trial or (4 if control else 1)
    inter = api.slots()[trial - 1]["placement"] == "inter"
    ids = {role: dict(uid=ident("U", i), ip=ident("I", i), name=ident("P", i),
                      node=ident("N", 1 + int(role == "client" and inter)))
           for i, role in enumerate(("target","witness","client"), 1)}
    first = dict(event_id="S000001", subject="F000001", state="trusted", version=1,
                 start_ns=NS, end_ns=NS + MS, payload="Y000001")
    after = dict(first, event_id="S000002", start_ns=3 * NS, end_ns=3 * NS + MS)
    src = dict(subject=first["subject"], ata_uid="U000005", reads=[first, after],
               before=first, after=after, revoke=None)
    policy, deletion, events, realizations, probes = None, None, [], [], []
    t0 = [2 * NS, 2 * NS]
    stop = 63 * NS
    if not control:
        after.update(state="revoked", version=2, payload="Y000002")
        t0[1] += 10 * MS
        src["revoke"] = dict(start_ns=t0[0], end_ns=t0[1], issued_ns=t0[0] + MS,
                             committed_ns=t0[0] + 2 * MS, subject=src["subject"],
                             payload=after["payload"], version=2)
        policy = dict(uid="U000004", rv="R000001", label_ns=[3200 * MS, 3250 * MS],
                      decision_ns=3100 * MS, post_ns=[3300 * MS, 3500 * MS],
                      creation_ns=[3350 * MS, 3400 * MS], selected=["U000001"],
                      types=["Ingress","Egress"], ingress=[], egress=[],
                      watch_added=["U000004"], watch_deleted=["U000004"], prior=[], competing=[],
                      source_chain=True, post_ok=True, selector_matches=True)
        deletion = dict(uid="U000004", start_ns=64 * NS, end_ns=64 * NS + MS,
                        precondition_uid="U000004", precondition_rv="R000001")
        stop = 80 * NS
        if indirect:
            for t in (3600 * MS, 7 * NS):
                realizations.append(dict(start_ns=t, end_ns=t + MS, policy_uid="U000004", identity=1,
                    endpoint=2, cep_uid="U000006", dest_uid="U000001", dest_ip="I000001",
                    revision=2, realized=3, rule_set="L000001", node="N000001"))
    for channel, flow in enumerate(("target", "witness", "target_health", "witness_health")):
        local = channel >= 2
        endpoint = ids[flow.split("_")[0]]
        actor = endpoint if local else ids["client"]
        for seq in range(252 if control else 268):
            start = 100 * MS + seq * 250 * MS
            loss = not control and not channel and 4 * NS <= start < 64 * NS
            duration = (180 if loss else 2) * MS
            p = dict(event_id=ident("E", len(probes) + 1), seq=seq, flow=flow, schema="p2/1",
                     node=actor["node"], clock_id="C000001", observer_uid=actor["uid"],
                     source_ip="loopback" if local else actor["ip"],
                     dest_ip="loopback" if local else endpoint["ip"], dest_uid=endpoint["uid"],
                     dest_port=8080, source_port=20000 + seq + channel * 500, timeout_ns=180 * MS,
                     http=None if loss else 200, status="TIMEOUT" if loss else "OK",
                     error="connect_timeout" if loss else None, rc=5 if loss else 0,
                     mono_clock="CLOCK_MONOTONIC", scheduling_lag_ns=1000,
                     utc_resolution_ns=1, monotonic_resolution_ns=1,
                     cpu_ns=1000, start_mono_ns=start, start_utc_ns=start,
                     end_mono_ns=start + duration, end_utc_ns=start + duration)
            if not loss:
                p["response_uid"] = endpoint["uid"]
            probes.append(p)
            if channel == 0 and 4 * NS <= start < 5250 * MS:
                events.append(dict(event_id=ident("H", len(events) + 1), time_ns=start + MS,
                     source_ip=p["source_ip"], dest_ip=p["dest_ip"], source_uid=p["observer_uid"],
                     dest_uid=p["dest_uid"], source_port=p["source_port"], dest_port=8080,
                     protocol="TCP", direction="INGRESS", node=endpoint["node"],
                     verdict="FORWARDED" if control else "DROPPED", ambiguous=False,
                     reason=None if control else "POLICY_DENIED",
                     policy_uid=None if control or indirect else "U000004", identity=1, endpoint=2))
    first.update(request_id="Q000001")
    after.update(request_id="Q000002")
    watches = {kind:dict(contiguous=True, through_ns=stop, changes=[])
               for kind in ("policies","cnp","ccnp","pods","ata")}
    before = dict(uid=src["ata_uid"], subject=src["subject"], state="TRUSTED", action=None,
                  observed=1, generation=1)
    final = before.copy()
    if not control:
        policy["chain"] = dict(request_id="Q000002", ata_uid=src["ata_uid"],
                               collector_end_mono_ns=3050*MS, decision_mono_ns=3100*MS,
                               state="REVOKED", action="quarantine", label_mono_ns=policy["label_ns"],
                               post_mono_ns=policy["post_ns"])
        final.update(state="REVOKED", action="quarantine")
        def changed(kind, uid, when, i, ip=None):
            return dict(type=kind, uid=uid, namespace="Z000001", rv=ident("R",i),
                        ip=ip, through_ns=when, selected=bool(ip))
        watches["policies"]["changes"] = [changed("ADDED","U000004",4*NS,1),
                                          changed("DELETED","U000004",65*NS,2)]
        watches["pods"]["changes"] = [changed("MODIFIED","U000001",4*NS,3,"I000001")]
    more = dict(namespace="Z000001", identities_after=copy.deepcopy(ids),
                identities_final=copy.deepcopy(ids), agent_unchanged=True, watches=watches,
                ata=dict(before=before, after=final, final=final),
                policy_scope=dict(prior=[], competing=[], after=[] if control else ["U000004"], final=[]),
                samples=[dict(start_ns=3*NS,end_ns=8*NS,hubble_end_ns=8*NS,agent_ok=True,errors=0,
                              flows=len(events))],
                observation_counts=dict(samples=1, flows=len(events), packet_rejected=0, unsupported=0,
                    duplicates=0, uuid_conflicts=0, realization_rejected=0,
                    realized=len(realizations),events=len(events)))
    observed = dict(first_loss=None, first_attributed_failure=None, confirmation=None, attribution=None,
                    applied_by_ns=None, recovery=None)
    visibility = dict(dropped=0 if control else 5, samples=1, forwarded_probes=5 if control else 0)
    if not control:
        src["revoke"].update(event_id="S000003", state="revoked")
        policy.update(name="P000004", namespace="Z000001", reconcile_id="J000001",
                      creation_ns=[3300*MS,3500*MS], created_second_ns=3*NS)
        label = dict(uid=policy["uid"], name=policy["name"], namespace="Z000001",
                     network_policy=True, tagged_uid=True, consistent=True, default_deny=False,
                     ingress=None, scoped=False)
        for e in events:
            e.update(denied_rules=[] if indirect else [label], conflicting_direction=False)
        for r in realizations:
            r.update(agent_uid="U000007", rules=[label])
            more["samples"].append(dict(start_ns=r["start_ns"],end_ns=r["end_ns"],hubble_end_ns=r["end_ns"],agent_ok=True,
                                        errors=0, flows=0))
        more["observation_counts"]["samples"] = visibility["samples"] = len(more["samples"])
        def hit(index):
            p = probes[index]
            return dict(event_id=p["event_id"], elapsed_ns=[p["end_utc_ns"] - 1 - t0[1],
                                                           p["end_utc_ns"] + 1 - t0[0]])
        batch = dict(first=hit(16), confirmed=hit(20), events=[ident("E",i) for i in range(17,22)],
                     verdicts=[], methods=[])
        confirmed = dict(batch, verdicts=[ident("H",i) for i in range(1,6)],
                         methods=["independent" if indirect else "direct"] * 5)
        recovered = {f:dict(event_id=ident("E",i * 268 + 261),
                            elapsed_ns=[1100999999,1102000001]) for i,f in enumerate(api.FLOWS)}
        observed.update(first_loss=hit(16), first_attributed_failure=hit(16), confirmation=batch,
                        attribution=confirmed, applied_by_ns=4101*MS, recovery=recovered)
    private = dict(visibility=visibility, observations=observed, status="ok", p2="CONTROL_OK" if control else "POLICY_BLOCK_OBSERVED",
                   causal="control" if control else "confirmed", problems=[], replayed=True)
    origin = dict(campaign=api.CAMPAIGN, version="2.3-kind", stage=stage, trial=trial, retry_of=None)
    return dict(id=ident("A", number or (2 if control else 1)), stage=stage, trial=trial, private=private, origin=origin,
                identities=ids, epoch=dict(utc_ns=0, mono_ns=0), clock_id="C000001",
                probes=probes, t0=t0, after_ns=62500 * MS, stop_ns=stop, source=src, policy=policy,
                deletion=deletion, events=events, realizations=realizations, **more)


def write_attempts(root, attempts):
    with (root / "attempts.jsonl").open("w", encoding="utf-8") as f:
        for a in attempts:
            f.write(json.dumps(a, separators=(",", ":")) + "\n")


def check_one(a):
    a["observation_counts"]["events"] = len(a["events"])
    a["observation_counts"]["flows"] = len(a["events"])
    a["samples"][0]["flows"] = len(a["events"])
    outcome = api.evaluate(a, api.slots()[a["trial"] - 1])
    api.compare(outcome, a["private"])
    return outcome


class TestCopies(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.dest = base / "out"
        self.src = base / "inputs"
        self.src.mkdir()
        for name in ("plan.jsonl","attempts.jsonl"):
            shutil.copyfile(EXPORT / name, self.src / name)
        self.rows = list(api.records(self.src / "attempts.jsonl"))
        self.pilot = self.rows[0]

    def reject_modified(self):
        write_attempts(self.src, self.rows)
        with self.assertRaises((api.Invalid, ValueError, KeyError, TypeError)):
            api.run(self.src, self.dest)
        self.assertFalse(self.dest.exists())

    def test_premier_pilote_reel(self):
        api.run(self.src, self.dest)
        proof = next(api.records(self.dest / "proofs.jsonl"))
        self.assertEqual((proof["stage"], proof["trial"], proof["status"]), ("pilot", 1, "invalid"))
        self.assertEqual(proof["reason"], "clock_span_exceeded")
        self.assertEqual(proof["clock"]["span_ns"], 49_619_590)
        self.assertTrue(proof["clock"]["same_clock"])
        self.assertEqual(proof["source"], {"reads": 3, "revoked": False})
        self.assertEqual([proof["probes"][f]["n"] for f in api.FLOWS], [0,0,16,14])
        self.assertEqual(proof["observations"]["samples"], 1)
        self.assertEqual(proof["observations"]["flows"], 0)
        self.assertIsNone(proof["t0"])
        self.assertIsNone(proof["causal"])
        if len(self.rows) == 1:
            with (self.dest / "missing.csv").open() as fp:
                self.assertEqual(len(list(csv.DictReader(fp))), 40)
            counts = json.loads((self.dest / "summary.json").read_text())
            self.assertFalse(counts["available"])
            self.assertEqual(counts["main"]["completed"], 0)
            self.assertEqual(counts["pilot"]["remaining"], [1,4])
        with self.assertRaises(api.Invalid):
            api.run(self.src, self.dest)

    def test_motif_horloge_sans_mesure(self):
        a = self.pilot
        delta = a["epoch"]["utc_ns"] - a["epoch"]["mono_ns"]
        for p in a["probes"]:
            for time in ("start", "end"):
                p[time + "_utc_ns"] = p[time + "_mono_ns"] + delta
        self.reject_modified()

    def test_pilote_requalifie_sans_preuve(self):
        self.pilot["private"].update(replayed=True, status="ok", p2="POLICY_BLOCK_OBSERVED",
                                     causal="confirmed")
        self.reject_modified()

    def test_sonde_dupliquee(self):
        self.pilot["probes"].append(self.pilot["probes"][0])
        self.reject_modified()

    def test_essai_duplique(self):
        self.rows.append(copy.deepcopy(self.pilot))
        self.reject_modified()

    def test_plan_tronque(self):
        p = self.src / "plan.jsonl"
        p.write_text("\n".join(p.read_text().splitlines()[:-1]) + "\n")
        self.reject_modified()

    def test_stages_separes(self):
        write_attempts(self.src, [artificial(), artificial(True), artificial(stage="main", number=3)])
        results, s, missing = api.summarize(self.src)
        self.assertEqual((len(results),s["pilot"]["completed"],s["main"]["completed"],len(missing)),
                         (3,2,1,39))
        self.assertTrue(s["available"])

    def test_pas_de_principal_sans_qualification(self):
        self.rows = [artificial(stage="main")]
        self.reject_modified()

    def test_principal_hors_ordre(self):
        self.rows = [artificial(), artificial(True), artificial(stage="main", trial=2, number=3)]
        self.reject_modified()

    def test_témoin_absent(self):
        a = artificial()
        a["probes"] = [p for p in a["probes"] if p["flow"] != "witness"]
        self.rows = [a]
        self.reject_modified()

    def test_dérive_de_cinq_ms_plus_une_ns(self):
        a = artificial()
        a["epoch"]["utc_ns"] = 5_000_000
        self.assertEqual(check_one(a)["status"], "ok")
        a["epoch"]["utc_ns"] += 1
        self.rows = [a]
        self.reject_modified()

    def test_verdict_dupliqué(self):
        a = artificial()
        a["events"][4] = dict(a["events"][0])
        self.rows = [a]
        self.reject_modified()


    def test_incident_historique_repris_avec_lien_explicite(self):
        retry = artificial(number=2)
        retry["origin"]["retry_of"] = "A000001"
        write_attempts(self.src, [self.pilot, retry, artificial(True, number=3)])
        results, summary, _ = api.summarize(self.src)
        self.assertTrue(summary["available"])
        self.assertEqual([x["status"] for x in results], ["invalid","ok","ok"])

    def test_rejet_mauvaise_filiation(self):
        for key,bad in (("stage","main"), ("trial",4), ("campaign","other"),
                        ("version","2.2-kind"), ("retry_of","A000004")):
            with self.subTest(key=key):
                retry = artificial(number=2)
                retry["origin"]["retry_of"] = "A000001"
                retry["origin"][key] = bad
                self.rows = [self.pilot, retry, artificial(True, number=3)]
                self.reject_modified()

    def test_rejet_pilote_historique_falsifie(self):
        self.pilot["probes"][0]["cpu_ns"] += 1
        self.reject_modified()

    def test_rejet_04_si_01_sans_attribution_ou_restauration(self):
        for key in ("attribution","recovery"):
            with self.subTest(key=key):
                first = artificial()
                first["private"]["observations"][key] = None
                self.rows = [first, artificial(True)]
                self.reject_modified()

    def test_rejet_second_essai_apres_verdict_terminal(self):
        for bad in ("failed","censored"):
            with self.subTest(status=bad):
                first = outcome(bad)
                write_attempts(self.src,[first])
                self.assertEqual(api.summarize(self.src)[0][0]["status"],bad)
                retry = artificial(number=2)
                retry["origin"]["retry_of"] = "A000001"
                for following in (retry, artificial(True)):
                    self.rows = [first,following]
                    self.reject_modified()

    def test_echec_du_temoin_interdit_principal(self):
        q, c = artificial(), artificial(True)
        c["events"].pop()
        update_stats(c)
        c["private"]["status"] = "failed"
        c["private"]["visibility"]["forwarded_probes"] = 4
        write_attempts(self.src,[q,c])
        self.assertFalse(api.summarize(self.src)[1]["available"])
        self.rows = [q,c,artificial(stage="main",number=3)]
        self.reject_modified()

    def test_ordre_strict_pilotes(self):
        self.rows = [artificial(True,number=1),artificial(number=2)]
        self.reject_modified()

    def test_verdict_nominal_sans_autres_preuves_non_admis(self):
        first = check_one(artificial())
        self.assertTrue(api.positive(first))
        for key, bad in (("stage","main"),("trial",4),("arm","control"),("status","failed"),
                         ("p2","CONTROL_OK"),("causal","indeterminate"),("private_match",False),
                         ("attribution",None),("recovery",{}),("removal_ns",None)):
            with self.subTest(key=key):
                self.assertFalse(api.positive(dict(first,**{key:bad})))
        self.assertTrue(api.negative(check_one(artificial(True))))

    def test_04_tente_apres_principal_sans_pilote(self):
        self.rows = [artificial(stage="main"), artificial(True)]
        self.reject_modified()


def update_stats(a):
    n = len(a["events"])
    a["observation_counts"].update(events=n,flows=n)
    a["samples"][0]["flows"] = n


def outcome(status):
    """Les observations défavorables de test restent des résultats complets et non rejouables."""
    a = artificial()
    if status == "failed":
        a["events"].pop()
    else:
        # Des contrôles stables mais aucun blocage avant l'horizon.
        a["policy"] = a["deletion"] = None
        a["watches"]["policies"]["changes"] = []
        a["watches"]["pods"]["changes"] = []
        a["policy_scope"]["after"] = []
        for p in a["probes"]:
            if p["flow"] == "target":
                p.update(http=200, error=None, rc=0, status="OK", response_uid=p["dest_uid"])
        for event in a["events"]:
            event.update(verdict="FORWARDED",reason=None,policy_uid=None)
    update_stats(a)
    refs = api.evaluate(a,api.slots()[0])
    assert refs["status"] == status
    a["private"].update(status=status, p2=refs["p2"], causal=refs["causal"],
                        observations=api.public_observations(refs))
    a["private"]["visibility"]["dropped"] = refs["network"]["dropped"]
    return a


class TestSimulations(unittest.TestCase):
    def test_rejet_mode_direct_et_restauration(self):
        out = check_one(artificial())
        self.assertEqual(len(out["attribution"]["pairs"]), 5)
        self.assertTrue(all(out["recovery"].values()))
        self.assertEqual(out["attribution"]["pairs"][0]["method"], "direct")
        self.assertLess(out["policy"]["creation_ns"][1], out["attribution"]["pairs"][0]["time_ns"])

    def test_rejet_indirect_encadré(self):
        a = artificial(indirect=True)
        self.assertEqual(check_one(a)["attribution"]["pairs"][0]["method"], "independent")
        a["realizations"][1]["revision"] += 1
        with self.assertRaises(api.Invalid):
            check_one(a)

    def test_témoin_cinq_transferts_et_aucun_rejet(self):
        a = artificial(True)
        self.assertEqual(len(check_one(a)["transmissions"]), 5)
        a["events"].append(dict(a["events"][0], event_id="H000006", verdict="DROPPED"))
        with self.assertRaises(api.Invalid):
            check_one(a)

    def test_quatre_transferts_insuffisants(self):
        a = artificial(True)
        a["events"].pop()
        with self.assertRaises(api.Invalid):
            check_one(a)

    def test_perte_conservée_sans_attribution(self):
        a = artificial()
        a["events"].pop()
        with self.assertRaises(api.Invalid):
            check_one(a)
        a["private"].update(status="failed", p2="REACHABILITY_LOSS", causal="indeterminate")
        a["private"]["observations"]["attribution"] = None
        a["private"]["visibility"]["dropped"] = 4
        r = check_one(a)
        self.assertIsNotNone(r["loss_confirmation"])
        self.assertIsNone(r["attribution"])
        self.assertTrue(r["private_match"])

    def test_règle_identités_temps_et_ports(self):
        a = artificial()
        for field, altered in (("policy_uid","U000999"), ("direction","EGRESS"), ("ambiguous",True),
                               ("dest_uid","U000002"), ("source_ip","I000001"), ("dest_port",8081),
                               ("time_ns",1), ("source_port",65534), ("protocol","UDP"),
                               ("node","N000002"), ("reason","OTHER")):
            with self.subTest(field=field):
                original = a["events"][1][field]
                a["events"][1][field] = altered
                with self.assertRaises(api.Invalid):
                    check_one(a)
                a["events"][1][field] = original

    def test_chaîne_de_révocation_et_retrait(self):
        a = artificial()
        for name, field, bad in (("policy","selected",["U000002"]), ("policy","prior",["U000004"]),
                                 ("policy","creation_ns",[NS,NS]), ("policy","watch_deleted",[]),
                                 ("deletion","precondition_uid","U000005"), ("deletion","start_ns",58*NS),
                                 ("deletion","precondition_rv","R000037")):
            with self.subTest(name=name, field=field):
                old = a[name][field]
                a[name][field] = bad
                with self.assertRaises(api.Invalid):
                    check_one(a)
                a[name][field] = old
        a["source"]["revoke"]["version"] += 1
        with self.assertRaises(api.Invalid):
            check_one(a)

    def test_trou_ou_absence_de_restauration(self):
        for start in (20*NS, 64*NS):
            a = artificial()
            a["probes"] = [p for p in a["probes"] if p["flow"] != "witness_health"
                           or p["start_utc_ns"] <= start]
            with self.assertRaises(api.Invalid):
                check_one(a)

    def test_horodatage_privé_altéré(self):
        a = artificial()
        a["private"]["observations"]["applied_by_ns"] += 1
        with self.assertRaises(api.Invalid):
            check_one(a)

    def test_alias_de_règle_absent(self):
        a = artificial()
        a["events"][-1]["denied_rules"] = []
        with self.assertRaises(api.Invalid):
            check_one(a)

    def test_adresse_réutilisée(self):
        a = artificial()
        a["identities_final"]["target"]["uid"] = "U003344"
        with self.assertRaises(api.Invalid):
            check_one(a)

    def test_chaîne_interrompue(self):
        a = artificial()
        a["policy"]["chain"]["request_id"] = "Q778899"
        with self.assertRaises(api.Invalid):
            check_one(a)

    def test_réponse_serveur_erronée(self):
        a = artificial()
        a["probes"][0]["response_uid"] = "U000002"
        with self.assertRaises(api.Invalid):
            check_one(a)


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        EXPORT = Path(sys.argv.pop(1))
    unittest.main()
