"""Isolated synthetic tests. Run only on the Azure test runner."""
from pathlib import Path
import runpy
import unittest

helpers = runpy.run_path(str(Path(__file__).with_name("guard.py")))
check = helpers["check"]
expected = helpers["expected"]
guid = helpers["guid"]


def fixture(initial=True):
    subscription = "10000000-0000-0000-0000-000000000001"
    scope = "/subscriptions/" + subscription
    role = guid(scope + "/resourceGroups/rg-trg31aks-19d3b7b-261229/append-verify")
    plan = {
        "complete": True, "errored": False, "checks": [{"status": "pass"}],
        "resource_changes": [],
        "variables": {k: {"value": v} for k, v in {
            "subscription_id": subscription,
            "test_principal_id": "10000000-0000-0000-0000-000000000002",
            "operator_object_id": "10000000-0000-0000-0000-000000000003",
            "append_role_resource_id": scope + "/providers/Microsoft.Authorization/roleDefinitions/" + role
        }.items()}
    }
    for address, identifier in expected(plan).items():
        change = {"actions": ["no-op"], "after": {"id": identifier}}
        if initial:
            suffix = ""
            if address.startswith("azapi_resource."):
                suffix = "?api-version=" + ("2022-04-01" if "grant" in address else "2023-05-01")
            change["importing"] = {"id": identifier + suffix}
        plan["resource_changes"].append({"address": address, "mode": "managed", "change": change})
    return plan


class ImportTests(unittest.TestCase):
    def test_exact(self):
        self.assertEqual(guid("abc"), "bf1678ba-018f-eacf-4141-40de5dae2223")
        self.assertEqual(check(fixture(), "new")["imports"], 19)
        self.assertEqual(check(fixture(False), "repeat")["imports"], 0)

    def test_drift(self):
        for action in (["update"], ["create", "delete"], ["forget"], ["delete"]):
            plan = fixture()
            plan["resource_changes"][-1]["change"]["actions"] = action
            with self.assertRaises(ValueError):
                check(plan)

    def test_missing_foreign_duplicate_or_deferred(self):
        for alter in (
            lambda p: p.update(complete=False), lambda p: p.update(errored=True),
            lambda p: p["checks"][0].update(status="unknown"),
            lambda p: p["resource_changes"].pop(),
            lambda p: p["resource_changes"].append(p["resource_changes"][1]),
            lambda p: p["resource_changes"][0]["change"]["importing"].update(id="tfstate"),
            lambda p: p["resource_changes"][0]["change"]["after"].update(id="tfstate"),
            lambda p: p["resource_changes"][0]["change"].pop("importing"),
            lambda p: p.update(resource_drift=[{}]), lambda p: p.update(deferred_changes=[{}]),
        ):
            plan = fixture()
            alter(plan)
            with self.assertRaises((ValueError, KeyError)):
                check(plan, "new")


if __name__ == "__main__":
    unittest.main()
