"""Audit one private Terraform plan from stdin. Never write the plan or show IDs."""
import hashlib
import json
import sys
import uuid


def guid(key):
    return str(uuid.UUID(bytes_le=hashlib.sha256(key.encode("utf-8")).digest()[:16]))


def expected(plan):
    variables = {k: v["value"] for k, v in plan["variables"].items()}
    sub = "/subscriptions/" + str(uuid.UUID(variables["subscription_id"]))
    test = variables["test_principal_id"]
    user = variables["operator_object_id"]
    append = variables["append_role_resource_id"]
    rg = sub + "/resourceGroups/rg-trg31aks-19d3b7b-261229"
    auth = "/providers/Microsoft.Authorization/"
    defs = auth + "roleDefinitions/"
    reader = sub + defs + "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
    if (uuid.UUID(test) == uuid.UUID(user) or
            append.lower() not in {(s + defs + guid(rg + "/append-verify")).lower() for s in (sub, rg)}):
        raise ValueError
    ids = {
        "azurerm_resource_group.lab": rg,
        "azurerm_user_assigned_identity.test": rg + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-test",
        "azurerm_role_definition.append_verify": append + "|" + rg,
    }
    for side in "ab":
        account = rg + "/providers/Microsoft.Storage/storageAccounts/trg31" + side + "pr19d3b7b261229"
        ids[f'azapi_resource.account["{side}"]'] = account
        for name in (["evidence", "state", "source"] if side == "a" else ["evidence"]):
            key = "evidence_" + side if name == "evidence" else name
            box = account + "/blobServices/default/containers/" + name
            ids[f'azurerm_storage_container.lab["{key}"]'] = box
            if name == "evidence":
                ids[f'azurerm_storage_container_immutability_policy.evidence["{key}"]'] = box + "/immutabilityPolicies/default"
            for who, obj in (("sp", test), ("user", user)):
                role = append if (who == "user") == (name == "source") else reader
                key_id = guid("/".join([box, obj, role]))
                ids[f'azapi_resource.grant["{key}_{who}"]'] = box + auth + "roleAssignments/" + key_id
    return ids


def check(plan, phase="auto"):
    if (plan.get("errored") is not False or plan.get("complete") is not True
            or plan.get("resource_drift") or plan.get("deferred_changes") or plan.get("action_invocations")
            or any(c["status"] != "pass" for c in plan.get("checks", []))):
        raise ValueError
    ids = expected(plan)
    imported = 0
    for resource in plan["resource_changes"]:
        change = resource["change"]
        if resource.get("mode") == "data" and change["actions"] in (["no-op"], ["read"]):
            continue
        if (resource["mode"] != "managed" or change["actions"] != ["no-op"]
                or resource.get("previous_address") or resource.get("deposed")):
            raise ValueError
        address = resource["address"]
        identifier = ids.pop(address).lower()
        if change["after"]["id"].lower() != identifier:
            raise ValueError
        if change.get("importing") is not None:
            imported += 1
            suffix = ""
            if address.startswith("azapi_resource.account"):
                suffix = "?api-version=2023-05-01"
            if address.startswith("azapi_resource.grant"):
                suffix = "?api-version=2022-04-01"
            if change["importing"]["id"].lower() != identifier + suffix:
                raise ValueError
    if ids or phase not in ("new", "repeat", "auto"):
        raise ValueError
    if phase == "new" and imported != 19 or phase == "repeat" and imported != 0:
        raise ValueError
    return {"ok": True, "managed": 19, "imports": imported, "mutations": 0}


if __name__ == "__main__":
    try:
        if len(sys.argv) > 2:
            raise ValueError
        result = check(json.load(sys.stdin), *(sys.argv[1:]))
    except Exception:
        print('{"ok":false,"reason":"invalid_or_mutating_plan"}')
        raise SystemExit(1) from None
    print(json.dumps(result, sort_keys=True))
