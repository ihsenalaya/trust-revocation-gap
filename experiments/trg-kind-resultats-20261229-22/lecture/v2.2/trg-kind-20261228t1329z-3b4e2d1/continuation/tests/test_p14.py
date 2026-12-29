from collections import Counter
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from src import p14 as p
from src import p14_live as live
from src import p14_observe as o

NS = "trg-p14-test"
LABELS = {"app": "sample"}
DIGESTS = {p.digest(p.REF)}
ENDPOINT = "unix:///run/containerd/containerd.sock"
ATTEMPT = "synthetic-01"
UID = "12345678-abcd-1234-abcd-0123456789ab"


def pod(i):
    return {"metadata": {"namespace": NS, "uid": UID[:-1] + str(i), "name": f"unit-{i}", "labels": LABELS,
                         "ownerReferences": [{"controller": True, "kind": "ReplicaSet", "uid": "rs1"}]},
            "spec": {"containers": [{"name": "app", "image": p.REF, "command": ["sleep", "3600"]}],
                     "terminationGracePeriodSeconds": 30, "nodeName": "node" + str(i)},
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
                       "containerStatuses": [{"name": "app", "state": {"running": {}}, "ready": True,
                                              "imageID": p.REF, "containerID": "containerd://" + str(i) * 64,
                                              "restartCount": 0}]}}


def pods():
    return {"apiVersion": "v1", "kind": "PodList", "metadata": {"resourceVersion": "20261227"},
            "items": [pod(1), pod(2)]}


def row(ms, s="ABSENT", host="h", probe="api", items=None):
    instant = int((ms + 1) * 1_000_000)
    return dict(host=host, boot="b", attempt=ATTEMPT, probe=probe, scope=NS, event=f"{host}-{probe}-{ms}",
                start_ns=instant, end_ns=instant + 50000, start_utc_ns=instant, end_utc_ns=instant + 50000,
                rc=0 if s != "UNKNOWN" else None, error="error" if s == "UNKNOWN" else None,
                items=items if items is not None else [], state=s)


class Plans(unittest.TestCase):
    def test_exact_balance(self):
        plan = p.blocks(20261227)
        self.assertEqual(len(plan), 30)
        self.assertEqual(Counter(map(tuple, plan)), {order: 5 for order in itertools.permutations(p.PROFILES)})
        nodes = Counter(n for b in p.blocks(20261227, ["a", "b", "c"]) for rec in b for n in rec["nodes"])
        self.assertEqual(nodes, {"a": 60, "b": 60, "c": 60})

    def test_population(self):
        self.assertEqual(len(p.baseline(pods(), NS, LABELS, "default", DIGESTS)), 2)
        for obj in (dict(deletionTimestamp="2026-01-01"), dict(namespace="other"), dict(uid="")):
            reply = pods()
            reply["items"][0]["metadata"].update(obj)
            with self.assertRaises(ValueError):
                p.baseline(reply, NS, LABELS, "default", DIGESTS)
        for key, val in (("ready", False), ("imageID", "sha256:" + "a" * 64), ("restartCount", 1)):
            reply = pods()
            reply["items"][0]["status"]["containerStatuses"][0][key] = val
            with self.assertRaises(ValueError):
                p.baseline(reply, NS, LABELS, "default", DIGESTS)

    def test_valid_list_only(self):
        reply = pods()
        reply["items"] = []
        self.assertEqual(p.api_items(reply, NS, LABELS, DIGESTS), [])
        reply["metadata"]["continue"] = "page-2"
        with self.assertRaises(ValueError):
            p.api_items(reply, NS, LABELS, DIGESTS)
        with self.assertRaises(KeyError):
            o.cri_items({}, NS, DIGESTS)

    def test_same_digest_new_label(self):
        reply = pods()
        reply["items"][1]["metadata"]["labels"] = {}
        self.assertFalse(p.api_items(reply, NS, LABELS, DIGESTS)[1]["scoped"])
        with self.assertRaises(ValueError):
            p.baseline(reply, NS, LABELS, "default", DIGESTS)

    def test_error_api_timeout_cri(self):
        err = subprocess.CompletedProcess(["kubectl"], 1, b'{"items":[]}', b"secret")
        with patch("subprocess.run", return_value=err):
            r = o.api_once("lab", NS, LABELS, DIGESTS, ATTEMPT)
        self.assertEqual((r["state"], r["rc"]), ("UNKNOWN", 1))
        self.assertNotIn("secret", str(r))
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("crictl", 1.5)):
            r = o.cri_once(ENDPOINT, NS, DIGESTS, ATTEMPT)
        self.assertEqual((r["state"], r["error"]), ("UNKNOWN", "TimeoutExpired"))
        self.assertEqual(r["calls"][0]["rc"], None)

    def test_ambiguous_runtime(self):
        c = dict(id="1" * 64, image={"image": p.REF}, imageRef=p.REF, labels={"io.kubernetes.pod.namespace": NS,
                 "io.kubernetes.pod.uid": UID, "io.kubernetes.pod.name": "unit"}, metadata={"name": "app"},
                 state="CONTAINER_RUNNING")
        self.assertEqual(o.cri_items({"containers": [c]}, NS, DIGESTS)[0]["uid"], UID)
        c["labels"]["io.kubernetes.pod.namespace"] = "other"
        with self.assertRaises(ValueError):
            o.cri_items({"containers": [c]}, NS, DIGESTS)

    def test_mismatch_host(self):
        with self.assertRaises(ValueError):
            p.windows([row(1), row(2, host="other")])
        self.assertIsNone(p.utc_bounds(row(1), {}))

    def test_unknown_breaks_gap_and_transient(self):
        result = p.windows([row(0, "PRESENT"), row(50), row(500, "UNKNOWN"), row(600), row(1000),
                            row(1550), row(2100), row(2400, "PRESENT")])
        self.assertEqual(result["unknown"], 1)
        self.assertEqual(result["sequences"][0]["first"]["event"], row(50)["event"])
        self.assertEqual(result["stable"]["first"]["event"], row(600)["event"])
        self.assertEqual(result["stable"]["confirmation"]["event"], row(2100)["event"])
        self.assertEqual(result["reappearances"][0]["seen"], row(2400)["event"])
        summary = p.windows([row(0), row(501), row(1501), row(2001)])
        self.assertEqual(summary["gaps"], 1)
        self.assertIsNone(summary["stable"])

    def test_bound_and_order(self):
        clocks = {("h", "b"): [-50, 50]}
        point = p.endpoints(p.windows([row(0, "PRESENT"), row(100), row(700), row(1200)]), clocks)
        self.assertEqual(point["cessation"], [999950, 101050050])
        self.assertEqual(p.order(p.difference(point["first"], point["cessation"])), "indeterminate")
        self.assertEqual(p.order(p.difference([1, 2], [3, 5])), "before")
        self.assertEqual(p.order(p.difference(None, [1, 2])), "missing")

    def test_block_matching(self):
        cells = {"a": {"grace0": {"m": [1, 2]}, "sigterm": {"m": [3, 4]}},
                 "b": {"grace0": {"m": [1, 2]}, "sigterm": {"m": [3, 4]}}, "c": {"sigterm": {}}}
        result = p.paired(cells, "m", draws=100)
        self.assertEqual((result["complete"], result["total_blocks"]), (2, 3))
        self.assertEqual(result["median_ns"], [-3, -1])
        self.assertEqual(result["ci95_ns"], [-3, -1])

    def test_multi_node(self):
        before = p.baseline(pods(), NS, LABELS, "default", DIGESTS)
        rows, clocks = {}, {}
        for probe, host in [("api", "mgmt"), ("cri", "node1"), ("cri", "node2"),
                            ("linux", "node1"), ("linux", "node2")]:
            present = [v for v in before if v["node"] == host or probe == "api"]
            seq = [row(0, "PRESENT", host, probe, present)]
            seq.extend(row(n, "ABSENT", host, probe) for n in (250, 500, 1000, 1500))
            rows[probe, host] = seq
            clocks[host, "b"] = [-5000, 5000]
        result = live.analyze(rows, before, clocks)
        self.assertTrue(result["confirmed"])
        self.assertFalse(result["reappeared"])
        rows["cri", "node1"].append(row(1750, "PRESENT", "node1", "cri",
                                        [{"running": True, "uid": "new", "cid": "new-id"}]))
        result = live.analyze(rows, before, clocks)
        self.assertEqual(result["replacement_uids"], ["new"])
        self.assertTrue(result["reappeared"])


class Linux(unittest.TestCase):
    def test_cgroup_binding_descendant_and_unreadable(self):
        root = Path(__file__).resolve().parents[1] / "synthetic"
        with tempfile.TemporaryDirectory(dir=root, prefix="p14-") as directory:
            tmp, cid = Path(directory), "a" * 64
            cg = tmp / "cg"
            proc = tmp / "proc"
            path = "kubepods/pod" + UID + "/" + cid
            target = cg / path
            target.mkdir(parents=True)
            (cg / "cgroup.controllers").write_text("cpu")
            (target / "cgroup.events").write_text("populated 1\nfrozen 0\n")
            (target / "cgroup.procs").write_text("12\n13\n")
            (proc / "self").mkdir(parents=True)
            (proc / "self/stat").write_text("ok")
            for pid in (12, 13):
                f = proc / str(pid)
                f.mkdir()
                (f / "cgroup").write_text(f"0::/{path}")
                (f / "stat").write_text(f"{pid} (a b)c) S 1 " + "0 " * 17 + "1234")
                (f / "status").write_text(f"NSpid:\t{pid}\t{pid - 11}")
            c = o.LinuxContainer(UID, cid, 12, p.REF, proc=proc, root=cg)
            self.assertEqual(sorted(i["role"] for i in c.read()["processes"]), ["member", "pid1"])
            (target / "cgroup.procs").write_text("13\n")
            (proc / "12/stat").unlink()
            self.assertEqual(c.read()["processes"][0]["role"], "member")
            (target / "cgroup.procs").write_text("")
            self.assertEqual(o.linux_once([c], ATTEMPT, NS)["state"], "UNKNOWN")
            (proc / "13/stat").unlink()
            (target / "cgroup.events").write_text("populated 0")
            self.assertEqual(o.linux_once([c], ATTEMPT, NS)["state"], "ABSENT")
            (cg / "cgroup.controllers").unlink()
            self.assertEqual(o.linux_once([c], ATTEMPT, NS)["state"], "UNKNOWN")

    @unittest.skipUnless(sys.platform == "linux", "Linux /proc only")
    def test_child_nonzero(self):
        result = o.witness(lambda row: None, duration_ns=200_000_000, expected_rc=7)
        self.assertEqual((result["state"], result["rc"]), ("UNKNOWN", 7))


if __name__ == "__main__":
    unittest.main()

