# SPDX-License-Identifier: Apache-2.0
"""Azure test harness. No calls to IMDS, ARM, the API server or a real CLI."""
import base64
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aks
import inventory as inv
import recipe
import permissions
import run

SUB = "00000000-0000-0000-0000-000000000001"
UID = "00000000-0000-0000-0000-000000000002"
PATH = f"/subscriptions/{SUB}/resourceGroups/{aks.GROUP}/providers/Microsoft.ContainerService/managedClusters/{aks.CLUSTER}"
ENV = dict(TRG_COMMIT="a"*40, TRG_GIB="128", TRG_APPROVED_MAX_GIB="256", TRG_ACR="demoacr",
           TRG_IMAGE="demoacr.azurecr.io/trg/buffer@sha256:" + "d"*64,
           TRG_LARGEST_BYTES="1073741824", TRG_PEAK_BPS="1024")


def fixture():
    nodes = []
    for i in ("1", "2"):
        nodes.append(dict(uid=i, version="v1.34.7", os="linux", arch="amd64", pool="system",
                          provider=f"azure:///subscriptions/{SUB}/resourceGroups/group/providers/Microsoft.Compute/virtualMachineScaleSets/vm/virtualMachines/{i}",
                          runtime="containerd://2.0.5", unschedulable=False, conditions=dict(
                            Ready="True", DiskPressure="False", MemoryPressure="False", PIDPressure="False")))
    root = dict(uid="d", ns="kube-system", name="cilium", kind="DaemonSet", ephemeral=0,
                owners=[], phase=None, images=["mcr.microsoft.com/oss/cilium:demo"])
    child = dict(root, uid="p", kind="Pod", name="cilium-demo", owners=["d"], phase="Running")
    command = dict(child, uid="cmd", name="command-0123456789abcdef", owners=[], ns="aks-command")
    return dict(host=command["name"], nodes=nodes, ns=[[n, n, "Active"] for n in inv.SYSTEM],
                checks=[str(int(v)) for _, _, _, v in inv.auth()], drivers=[[inv.DISK, "id"]],
                objects=[root, child, command], classes=[], conflicts=[], bound=[])


def inspect(data):
    return inv.review(data, dict(node_group_sha256=aks.key("group"), version="1.34.7"), SUB)


class Checks(unittest.TestCase):
    def test_inventory(self):
        data = fixture()
        lines = [data["host"]] + [aks.serial(data[k]).decode() for k in inv.COMMANDS] + data["checks"] + ["TRG-END"]
        self.assertEqual(inv.parse("\n".join(lines)), data)
        self.assertTrue(all(inspect(data)["admission"].values()))
        with self.assertRaises(aks.Halt):
            inv.parse("\n".join(lines[:-1]))
        self.assertNotIn(" create -f ", inv.script())

    def test_foreign_pod_and_ownership(self):
        for mutation in (dict(owners=[]), dict(ns="default"), dict(images=["example.invalid/x"]),
                         dict(ephemeral=1), dict(name="foreign"), dict(owners=["absent"])):
            data = fixture()
            data["objects"][1].update(mutation)
            self.assertFalse(inspect(data)["admission"]["foreign_free"])
        data = fixture()
        data["nodes"][0]["conditions"]["DiskPressure"] = "True"
        self.assertFalse(inspect(data)["admission"]["two_ready"])
        data = fixture()
        data["checks"][-1] = "1"
        self.assertFalse(inspect(data)["admission"]["least_privilege"])

    def test_seal(self):
        row = dict(inspect(fixture()), schema=run.SCHEMA, passed=True, mode="inventory", started_utc_ns=1,
                   end_utc_ns=time.time_ns(), cluster_sha256="a"*64, cluster_uid_sha256="b"*64)
        row["result_sha256"] = aks.sha(row)
        body = aks.serial(row)
        env = dict(TRG_INVENTORY_B64=base64.b64encode(body).decode(), TRG_INVENTORY_SHA256=row["inventory_sha256"],
                   TRG_INVENTORY_RECEIPT_SHA256=aks.sha(body))
        self.assertEqual(run.sealed(env, row), aks.sha(body))
        with self.assertRaises(aks.Halt):
            run.sealed(env, dict(row, cluster_uid_sha256="c"*64))
        with self.assertRaises(aks.Halt):
            run.sealed(dict(env, TRG_INVENTORY_RECEIPT_SHA256="0"*64), row)

    def test_origin(self):
        cid = "d"*32
        origin = "https://" + aks.ARM
        end = PATH + "/commandResults/" + cid + aks.API
        self.assertEqual(aks.location(PATH, origin + end), cid)
        for url in ("http://" + aks.ARM + end, "https://example.invalid" + end, origin + end + "&x=y",
                    origin + end.replace(aks.CLUSTER, "another")):
            with self.assertRaises(aks.Halt):
                aks.location(PATH, url)

    def test_ambiguous_request_not_retried(self):
        s = object.__new__(aks.Session)
        s.cluster, s.k8s, s.audit = {}, "fixture", []
        with patch.object(s, "identity", return_value={}), patch.object(s, "remaining"), patch.object(
                s, "exchange", side_effect=TimeoutError) as wire:
            with self.assertRaises(TimeoutError):
                s.invoke("check", "echo TEST")
        self.assertEqual(wire.call_count, 1)
        self.assertFalse(s.audit[0]["complete"])

    def test_scope_and_revocation(self):
        files = recipe.objects(ENV)
        self.assertEqual(len(files), 9)
        self.assertNotIn(b"Deployment", files["Pod"][2])
        created = {k: (UID, "10") for k in ("Namespace", "RoleBinding", "ClusterRoleBinding")}

        class Capture:
            def invoke(self, phase, command):
                self.command = command
                return "TRG-UNBOUND"
        client = Capture()
        recipe.revoke_bindings(client, UID, created)
        self.assertEqual(client.command.count("delete --raw="), 2)
        self.assertEqual(client.command.count("preconditions"), 2)
        self.assertNotIn("persistentvolum", client.command)
        created["RoleBinding"] = (UID, "10; bad")
        with self.assertRaises(aks.Halt):
            recipe.revoke_bindings(client, UID, created)

    def test_permission_split_and_inheritance(self):
        combined, split = permissions.required(), permissions.scopes()
        self.assertEqual(combined["read"], split["read"])
        self.assertEqual(sorted(combined["additional"]), sorted(split["additional"]+split["namespace_additional"]))
        self.assertEqual(split["namespace"], inv.NS)
        self.assertFalse(set(split["additional"]) & set(split["namespace_additional"]))
        wanted = list(inv.auth())
        for obj in recipe.pod.role_objects(True):
            if obj["kind"] not in ("Role", "ClusterRole"):
                continue
            local = obj["kind"] == "Role"
            effective = split["read"] + split["namespace_additional" if local else "additional"]
            for rule in obj["rules"]:
                group = rule["apiGroups"][0]
                res = rule["resources"][0]
                name = (group + "/" if group else "") + res
                target = res + ("." + group if group else "")
                if rule.get("resourceNames"):
                    target += "/" + rule["resourceNames"][0]
                for verb in rule["verbs"]:
                    self.assertIn((verb, target, local, True), wanted)
                    action = "write" if verb == "patch" else "read"
                    self.assertIn(permissions.PREFIX + name + "/" + action, effective)

    def test_server_dry_run_order_and_refusal(self):
        class Reject:
            def invoke(self, phase, command, files):
                self.command = command
                return "TRG-DENIED-ClusterRole"
        wire = Reject()
        with self.assertRaisesRegex(aks.Halt, "dry_run_unconfirmed_ClusterRole"):
            recipe.create(wire, UID, recipe.objects(ENV), recipe.PREPARE, {})
        command = wire.command
        self.assertEqual(command.count("create --dry-run=server"), 4)
        offsets = [command.index(s) for s in (
            "--dry-run=server -f clusterrole.json", "create -f namespace.json",
            "--dry-run=server -f role.json", "create -f role.json", "create -f clusterrole.json",
            "--dry-run=server -f rolebinding.json", "--dry-run=server -f clusterrolebinding.json",
            "create -f storageclass.yaml", "create -f persistentvolumeclaim.yaml",
            "create -f rolebinding.json", "create -f clusterrolebinding.json")]
        self.assertEqual(offsets, sorted(offsets))

    def test_log_allowlist(self):
        recipe.safe_raw({"ok": True, "hash": "1"*64})
        with self.assertRaises(aks.Halt):
            recipe.safe_raw({"x": "private text"})


if __name__ == "__main__":
    unittest.main()
