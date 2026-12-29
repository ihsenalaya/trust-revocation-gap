#!/usr/bin/env python3
"""Comparaisons et tests négatifs sur copies en mémoire des exports pseudonymisés."""
import csv
import hashlib
import importlib.util
import io
from pathlib import Path
import sys
import unittest


HERE = Path(__file__).resolve().parent
SRC = HERE.parents[1] / "export/p2"
SPEC = importlib.util.spec_from_file_location("attribution", HERE/"diagnostic_attribution.py")
q = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(q)


class Attribution(unittest.TestCase):
    def setUp(self):
        self.items = q.load(SRC)
        self.old, self.pilot, self.evidence = self.items

    def reject(self):
        with self.assertRaises((ValueError,TypeError,KeyError,StopIteration)):
            q.render(*self.items)

    def test_histories_are_separate(self):
        data,_,_ = q.diagnose(*self.items)
        self.assertEqual((data["prior_invalid"],data["id"]),("A000001","A000002"))
        self.assertEqual((data["historical_span_ns"],data["clock_span_ns"]),(49619590,61566))
        self.assertEqual((data["status"],data["observed"],data["causal"]),
                         ("failed","REACHABILITY_LOSS","indeterminate"))
        self.assertEqual(data["source"]["source_reads"],29)
        self.assertEqual(data["source"]["reads_revoked"],25)

    def test_clock_out_of_bounds(self):
        self.pilot["epoch"]["utc_ns"] += 6_000_000
        self.reject()

    def test_counts_and_coverage(self):
        r, _,_ = q.diagnose(*self.items)
        self.assertEqual([(x["n"],x["OK"],x["TIMEOUT"]) for x in r["flows"]],
                         [(239,36,203)]+[(240,240,0)]*3)
        self.assertEqual(r["longest_loss_run"],203)
        self.assertTrue(all(f["baseline_ok"]==5 and f["restored_high_ns"]<=15*q.S for f in r["flows"]))
        self.assertEqual((r["flows"][0]["post_ok"],r["flows"][0]["post_n"]),(58,59))

    def test_independent_timing_counts(self):
        data,probes,_ = q.diagnose(*self.items)
        net = data["network"]
        self.assertEqual((net["denied_in_window"],net["denied_without_rule_uid"],net["dropped_outside"]),
                         (408,408,4))
        self.assertEqual((net["matching_full_losses"],net["probes_with_drops"],net["matching_boundary"]),
                         (406,203,2))
        edge = [p for p in probes if p["crosses_horizon"]]
        self.assertEqual([(p["seq"],p["complete_60s"],p["compatible_drops"])for p in edge],[(244,0,2)])
        packets = [event for p in probes for event in p["events"].split()]
        self.assertEqual(len(packets),len(set(packets)))
        self.assertEqual(len(packets),408)
        self.assertEqual(net["rule_attributions"],0)
        self.assertEqual(net["drops_per_loss"],{2:203})

    def test_sequential_rejection_reasons(self):
        data,_,detail = q.diagnose(*self.items)
        self.assertEqual(sum(not row["endpoint_pod_field"] for row in detail),11)
        self.assertEqual(data["first_failed_check"],{"depot_vide":4,"nom_pod_absent":7})
        self.assertEqual(sum(not row["rules"] and row["phase"]=="avant" for row in detail),1)
        self.assertEqual(sum(not row["rules"] and row["phase"]=="apres_retrait" for row in detail),3)

    def test_timing_intervals(self):
        r,_,_ = q.diagnose(*self.items)
        times = {t["event"]:(t["low_ns"],t["high_ns"]) for t in r["chronology"]}
        self.assertEqual(times["creation_regle"], (2915986404,2937555394))
        self.assertEqual(times["premiere_perte"], (9356875252,9367259856))
        self.assertEqual(times["cinquieme_perte"], (10356779477,10367164081))
        self.assertEqual(times["retour_target"], (1265865389,1595981287))

    def test_false_causal_claim(self):
        self.pilot["private"]["causal"]="confirmed"
        self.reject()

    def test_wrong_rule_uid(self):
        self.pilot["deletion"]["precondition_uid"]="U999999"
        self.reject()

    def test_missing_trigger_link(self):
        self.pilot["policy"]["chain"]["request_id"]="Q999999"
        self.reject()

    def test_duplicate_packet(self):
        self.pilot["events"].append(self.pilot["events"][0])
        self.reject()

    def test_imputed_policy_uid(self):
        p = next(e for e in self.pilot["events"] if e["verdict"]=="DROPPED")
        p["policy_uid"] = self.pilot["policy"]["uid"]
        self.reject()

    def test_duplicate_probe(self):
        self.pilot["probes"].append(self.pilot["probes"][0])
        self.reject()

    def test_absent_witness(self):
        self.pilot["probes"] = [p for p in self.pilot["probes"] if p["flow"]!="witness"]
        self.reject()

    def test_missing_recovery_evidence(self):
        self.pilot["private"]["observations"]["recovery"]["target"] = None
        self.reject()

    def test_independent_sample_missing(self):
        self.evidence.pop()
        self.reject()

    def test_sample_unrelated(self):
        self.evidence[2]["start_ns"] += 1
        self.reject()

    def test_sample_from_wrong_attempt(self):
        self.evidence[0]["id"] = self.old["id"]
        self.reject()

    def test_secret_free_and_deterministic(self):
        outputs = q.render(*self.items)
        repeat = q.render(*q.load(SRC))
        self.assertEqual(set(outputs), {"diagnostic.md","diagnostic.json","flux.csv","chronologie.csv",
                                        "sondes-cible.csv","echantillons.csv"})
        for name,value in outputs.items():
            self.assertEqual(hashlib.sha256(value.encode()).digest(),hashlib.sha256(repeat[name].encode()).digest())
            self.assertNotRegex(value,r"(?i)(?:[a-z]:[\\/]|/(home|mnt|tmp|Users)/|trg-kind-\d|Bearer |"
                                       r"[a-f0-9]{64}|(?:\d+\.){3}\d+\b|https?://)")
        self.assertEqual(len(list(csv.DictReader(io.StringIO(outputs["echantillons.csv"])))),11)
        self.assertEqual(len(list(csv.DictReader(io.StringIO(outputs["flux.csv"])))),4)

    def test_no_overwrite(self):
        with self.assertRaises(q.Invalid):
            q.run(SRC,SRC)


if __name__ == "__main__":
    if len(sys.argv)>1 and not sys.argv[1].startswith("-"):
        SRC = Path(sys.argv.pop(1))
    unittest.main()
