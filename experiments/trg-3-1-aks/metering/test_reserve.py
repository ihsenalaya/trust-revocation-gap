# SPDX-License-Identifier: Apache-2.0
"""Private Azure runner only. Synthetic accounting cases and independent admission contract."""
from pathlib import Path
import copy
import json
import runpy
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import reserve as r

NOW = r.ts("2026-12-30T00:01:00Z")
WINDOW = dict(now=NOW, valid_until=NOW+300, stop_at=NOW+9300)
OBS = "2026-12-30T00:00:00Z"
S = r.CAMPAIGN
HASH = r.m.digest


def hash_id(label):
    return HASH(label.encode())


def example():
    test = dict(target="ACI", scope="dedicated", reason="LOST_PROGRESS", last_progress_utc=r.START,
                stop_utc="2026-12-29T22:15:00Z", confirmed_utc="2026-12-29T22:16:00Z",
                state="Stopped", verified=True, kept=2, lease_sha256=hash_id("lease"), watchdog="Disabled")
    refused = dict(name="aci-trg31-scope-01", workflow="stop-aci-trg31-scope-01",
                   state="Disabled", failure_utc="2026-12-29T23:32:45Z", error="ContainerGroupQuotaReached",
                   quota="StandardCores", used=10, limit=10, group_absent=True, compute_started=False, verified=True)
    records = [dict(name="aci-trg31-demo-" + str(i), state="Succeeded", process="Terminated", exit=0,
                    start=r.START, end="2026-12-29T22:00:15Z", cpu=1, gib=2, source=hash_id(str(i)))
               for i in range(9)]
    records.append(dict(name=r.m.LOSS, state="Stopped", process=None, exit=None, start=None, end=None,
                        cpu=1, gib=1, source=None))
    archived = [dict(name=x["name"], state=x["state"], archive_sha256=hash_id(x["name"]),
                     log_sha256=hash_id("log-" + x["name"]), log_bytes=100, copies_verified=2,
                     arm_absent=True, verified_utc="2026-12-29T23:45:00Z") for x in records]
    flows = [dict(name="stop-" + x["name"], state="Disabled") for x in records]
    flows += [dict(name=r.m.GUARD, state="Disabled"), dict(name=refused["workflow"], state="Disabled")]
    first = dict(scope="dedicated ARM only", registered="2026-12-29T22:30:00Z",
                 survey_utc="2026-12-29T23:40:00Z", target=[], aci=records, resources=35,
                 workflows=flows, acr=[dict(id="ddd", state="Succeeded", start="2026-12-29T23:30:00Z",
                                           end="2026-12-29T23:31:40Z", cpu=2, outputs=["@"])])
    second = dict(first, survey_utc="2026-12-29T23:50:00Z", aci=[], resources=25)
    third = copy.deepcopy(second)
    third.update(survey_utc="2026-12-29T23:58:00Z")
    for run in ("dde", "ddf"):
        third["acr"].append(dict(id=run, state="Succeeded", start="2026-12-29T23:51:00Z",
                                 end="2026-12-29T23:52:00Z", cpu=2, outputs=[]))
    fresh = copy.deepcopy(third)
    fresh.update(survey_utc=OBS)
    fresh["acr"].append(dict(id="ddg", state="Succeeded", start="2026-12-29T23:59:00Z",
                             end="2026-12-29T23:59:30Z", cpu=2, outputs=[]))
    cost = r.pack(dict(properties=dict(columns=[], rows=[], nextLink=None)))
    job = dict(campaign=S, ids=r.IDS, phase="initial", executable_sha256=hash_id("script"))
    work = dict(campaign=S, ids=r.IDS, phase="initial", mode="create", status="READY",
                concurrency=1, in_flight=0, batch=1, scheduled_seconds=7200,
                workload_sha256=HASH(r.pack(job)), plan_sha256=r.PLAN)
    f = dict(schema="trg.aks.finance/1", campaign=S, observed_utc=OBS,
             cost_scope="rg-"+S, cost_http=200, cost_type="ActualCost", cost_sha256=HASH(cost),
             fx_at=r.START, fx_source="synthetic", fx_eur_per_usd_ppm=950000, fx_evidence_sha256=hash_id("fx"),
             authorizes_aks=True, authority_at=r.START, authority_sha256=hash_id("authority"),
             limit_microusd=75000000, limit_seconds=259200, authority_deadline=r.END,
             automation_seconds=[14, 6, 6, 10], automation_evidence_sha256=hash_id("jobs"),
             no_push_ids=["dde", "ddf", "ddg"], network_7d_microusd=7000000)
    return {"power.json":r.pack(first), "after-retirement.json":r.pack(second),
            "power-after-inventory.json":r.pack(third), "survey.json":r.pack(fresh),
            "stop-test.json":r.pack(test), "retired.json":r.pack(dict(schema="trg.aci.retired/1", entries=archived)),
            "not-started.json":r.pack(dict(schema="trg.aks.not-started/1", scope="dedicated ARM only",
                                           entries=[refused])), "cost-arm.json":cost, "finances.json":r.pack(f),
            "COST_AND_POWER.md":b"D4as_v7 0,213 P6 12,3499 0,1666 0,0192",
            "workload.json":r.pack(job), "work.json":r.pack(work)}


def alter(inputs, path="finances.json", **changes):
    inputs[path] = r.pack(dict(json.loads(inputs[path]), **changes))


def contract(files):
    # Reuse Gate.cost_review itself, with a stub only for the surrounding file store.
    admit = runpy.run_path(str(HERE.parent/"control"/"admit.py"))
    class Source:
        verified = False
        def raw(self, key):
            return files[key]
        def get(self, key):
            return json.loads(self.raw(key))
    actor = dict(campaign=S, environmentName="AzureCloud", state="Enabled", name="FHIR", phase="initial",
                 mode="create", **{k:"00000000-0000-0000-0000-000000000001"
                                   for k in ("actor_id", "tenant_id", "subscription_id")})
    limit = admit["utc"](WINDOW["stop_at"])
    files.update({"identity.json":r.pack(actor), "lease.json":r.pack(dict(utcLimit=limit)),
                  "workflow.json":r.pack(dict(properties=dict(parameters=dict(deadline=dict(value=limit)))))})
    return admit["Gate"](Source(), "initial", NOW).cost_review()


class Reservations(unittest.TestCase):
    def test_contract(self):
        files = example()
        result = r.build(files, **WINDOW)
        self.assertEqual(set(result), {"budget.json", "fx.json", "ledger.json", "tariff.json"})
        self.assertEqual(contract(dict(files, **result))["scheduled_seconds"], 7200)
        b = json.loads(result["budget.json"])
        self.assertIsNone(b["posted_observation"])
        self.assertEqual(b["posted_microusd"], 0)
        self.assertEqual(b["meters"]["storage"]["reserve_microusd"], 1920000)
        self.assertEqual(b["meters"]["network"]["reserve_microusd"], 7000000)
        self.assertEqual(b["meters"]["compute"]["next_microusd"], 852000)
        self.assertEqual(b["meters"]["compute"]["reserve_microusd"], 213000)
        self.assertEqual(b["meters"]["acr_tasks"]["next_microusd"], 240000)
        self.assertEqual(sum(b["meters"]["registry"].values()), 7*166600)
        draft = r.preview(files, **WINDOW)
        self.assertEqual(draft["quote_sha256"], HASH(result["budget.json"]))
        self.assertFalse(draft["authorizes_aks"])
        self.assertEqual(draft["reserved_seconds"]["future_automation"], 3590)
        self.assertGreater(draft["projected_30d_microusd"], draft["forecast_microusd"])

    def test_refused_inputs(self):
        files = example()
        for key in r.MANDATORY:
            with self.subTest(key=key), self.assertRaises(r.m.Refusal):
                r.build({k:v for k,v in files.items() if k != key}, **WINDOW)
        for changes in (dict(authorizes_aks=False), dict(authorizes_aks=1), dict(cost_http=403),
                        dict(fx_at="2026-12-20T00:00:00Z"), dict(fx_source=""), dict(cost_sha256="b"*64),
                        dict(limit_seconds=259201), dict(network_7d_microusd=0), dict(automation_seconds=[14, 6]),
                        dict(future_automation_seconds=[259200]), dict(no_push_ids=["dde", "ddf"])):
            data = files.copy()
            alter(data, **changes)
            with self.assertRaises(r.m.Refusal):
                r.build(data, **WINDOW)

    def test_observed_posting_review(self):
        files = example()
        invoice = dict(properties=dict(columns=[dict(name="Currency"), dict(name="PreTaxCost")],
                                       rows=[["EUR", 19]]))
        files["cost-arm.json"] = r.pack(invoice)
        alter(files, cost_sha256=HASH(files["cost-arm.json"]))
        quote = r.preview(files, **WINDOW)
        self.assertTrue(quote["needs_review30"])
        with self.assertRaisesRegex(r.m.Refusal, "independent_review_required"):
            r.build(files, **WINDOW)
        files["review30.json"] = r.pack(dict(campaign=S, decision="APPROVED", at=OBS,
                forecast_microeur=quote["forecast_microeur"], quote_sha256=quote["quote_sha256"]))
        result = r.build(files, **WINDOW)
        self.assertTrue(contract(dict(files, **result))["review_30_eur"])
        self.assertEqual(json.loads(result["budget.json"])["posted_microusd"], 20000000)
        alter(files, "review30.json", quote_sha256="b"*64)
        with self.assertRaises(r.m.Refusal):
            r.build(files, **WINDOW)

    def test_hard_caps(self):
        files = example()
        with self.assertRaises(r.m.Refusal):
            r.build(files, **dict(WINDOW, stop_at=NOW+9299))
        files["cost-arm.json"] = r.pack(dict(properties=dict(
            columns=[dict(name="Cost"), dict(name="Currency")], rows=[[75,"USD"]])))
        alter(files, cost_sha256=HASH(files["cost-arm.json"]))
        with self.assertRaisesRegex(r.m.Refusal, "usd_cap"):
            r.preview(files, **WINDOW)

    def test_freshness_and_no_active_resource(self):
        for changed in (dict(target=[dict(kind="AKS",state="Stopped")]),
                        dict(aci=[dict(state="Running")]), dict(survey_utc="2026-12-29T23:40:00Z")):
            data = example()
            alter(data, "survey.json", **changed)
            with self.assertRaises(r.m.Refusal):
                r.build(data, **WINDOW)
        data = example()
        alter(data, "work.json", ids=["inventory","access-test","csi"])
        with self.assertRaises(r.m.Refusal):
            r.build(data, **WINDOW)

    def test_foreign_or_incomplete_bill(self):
        for props in (dict(rows=[], nextLink="opaque"),
                      dict(columns=[dict(name="Cost"),dict(name="Currency")],rows=[[1,"GBP"]])):
            data = example()
            data["cost-arm.json"] = r.pack(dict(properties=props))
            alter(data, cost_sha256=HASH(data["cost-arm.json"]))
            with self.assertRaises(r.m.Refusal):
                r.build(data, **WINDOW)


if __name__ == "__main__":
    unittest.main()
