"""Fixtures en mémoire, sans réseau, sans accès à un nœud ou à Azure."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import bounds as b
import render
import seal


def fixture():
    epoch = 1800000000*b.SECOND
    cfg = dict(schema="trg.aks.nodecheck/1", campaign=b.CAMPAIGN, batch=1, session="a"*20,
               image=b.IMAGE, opens_ns=epoch, expires_ns=epoch+600*b.SECOND,
               api_service="10.186.0.1", api_private="10.182.0.10", nodes={})
    for key in ("plan","cluster_id","ca","kube_system_uid","namespace_uid","code","storage"):
        cfg[key+"_sha256"] = b.sha(key.encode())
    reports = {}
    for role in ("a","b"):
        ids = {k:b.sha((role+k).encode()) for k in b.IDENTITY}
        platform = dict(os="Ubuntu 24.04.3 LTS", kernel="test-kernel", kubelet="v1.35.10",
                        runtime="containerd://test")
        cfg["nodes"][role] = dict(name="test-"+role,**ids,**platform)
        header = struct.pack("<HBBIIIII",0xEB9F,1,0,24,0,16,16,16)
        status = dict(v2=True,controllers=["cpu","memory","pids"], btf_size=56,
                      btf_header=header.hex(), btf_sha256="b"*64, boot=ids["boot"], timens_offset_ns=0)
        polls = []
        for n in range(14):
            start = (1+10*n+(7 if role == "b" else 0))*b.SECOND
            polls.append(dict(start_ns=start, end_ns=start+1000, ids=ids,platform=platform,
                              flags=dict(Ready="True",MemoryPressure="False",DiskPressure="False",PIDPressure="False"),
                              psi=dict(cpu=n,io=n,memory=n)))
        reports[role] = dict(role=role, complete=True, errors=[], frames=[], connection="c"*64,
                             pod_uid_sha256=b.sha(role.encode()), health=polls,system=status)
    for i in range(b.N):
        t = i*b.STEP+(2000 if i else 0)

        def sample(is_b, relative):
            mono = (9 if is_b else 2)*b.SECOND+t+relative
            return [mono, epoch+2*b.SECOND+t+relative+(1000000 if is_b else 0), mono+100]

        t1,t2,t3,t4 = sample(False,0),sample(True,400000),sample(True,450000),sample(False,850000)
        reports["a"]["frames"].append(dict(seq=i,first=t1,last=t4,peer=[t2,t3]))
        reports["b"]["frames"].append(dict(seq=i,first=t2,last=t3,peer=t1))
    for report in reports.values():
        report["inventory_sha256"] = b.sha(b.pack(cfg))
    return cfg, reports


class TestBounds(unittest.TestCase):
    def test_domain_and_offset(self):
        cfg, reports = fixture()
        ans = b.replay(cfg,reports)
        self.assertEqual(ans["status"],"QUALIFIED")
        self.assertEqual(ans["b_correction_ns"],-1000000)
        self.assertEqual(len(ans["corrected_b_ns"]),481)
        self.assertEqual(ans["local"]["a"]["primary_span_ns"],100)
        self.assertGreaterEqual(ans["local"]["b"]["duration_ns"],120*b.SECOND)

    def test_inclusive_threshold(self):
        cfg, records = fixture()
        entry = records["a"]["frames"][10]["first"]
        entry[1] += b.MAX-100
        self.assertEqual(b.local_bounds(cfg,records["a"],"a")["span_ns"], b.MAX)
        entry[1] += 1
        with self.assertRaisesRegex(b.Reject,"clock_span"):
            b.local_bounds(cfg,records["a"],"a")

    def test_skew_even_with_no_drift(self):
        cfg, records = fixture()
        for row in records["b"]["frames"]:
            row["first"][1] += 6000000
            row["last"][1] += 6000000
        with self.assertRaisesRegex(b.Reject,"relative_clock"):
            b.replay(cfg,records)

    def test_no_best_window(self):
        cfg, records = fixture()
        records["b"]["frames"].pop(40)
        with self.assertRaisesRegex(b.Reject,"readings"):
            b.replay(cfg,records)
        cfg, records = fixture()
        records["a"]["frames"][3]["seq"] = 2
        with self.assertRaisesRegex(b.Reject,"order"):
            b.replay(cfg,records)

    def test_vm_identity(self):
        for field in ("name", *b.IDENTITY):
            cfg, records = fixture()
            cfg["nodes"]["b"][field] = cfg["nodes"]["a"][field]
            with self.assertRaisesRegex(b.Reject,"same_host"):
                b.replay(cfg,records)

    def test_no_coverage_after_pressure(self):
        cfg, records = fixture()
        records["a"]["health"][3]["flags"]["DiskPressure"] = "True"
        with self.assertRaisesRegex(b.Reject,"pressure"):
            b.replay(cfg,records)
        cfg, records = fixture()
        records["a"]["health"].pop(5)
        with self.assertRaisesRegex(b.Reject,"health_gap"):
            b.replay(cfg,records)
        cfg, records = fixture()
        records["a"]["system"]["btf_header"] = "00"*24
        with self.assertRaisesRegex(b.Reject,"btf_invalid"):
            b.replay(cfg,records)
        cfg, records = fixture()
        records["a"]["system"]["v2"] = False
        with self.assertRaisesRegex(b.Reject,"kernel"):
            b.replay(cfg,records)

    def test_authentication(self):
        cfg, records = fixture()
        key = {"proof-a":bytes([1])*32,"proof-b":bytes([2])*32}
        saved = {k:b.signed(key["proof-"+k],v) for k,v in records.items()}
        self.assertEqual(seal.evaluate(cfg,key,saved)["status"], "QUALIFIED")
        saved["a"]["tag"] = "0"*64
        self.assertEqual(seal.evaluate(cfg,key,saved)["reason"], "auth")
        self.assertEqual(seal.evaluate(cfg,key,{})["reason"], "missing")

    def test_jobs(self):
        cfg,_ = fixture()
        for role in ("a","b","seal"):
            job = render.job(cfg,role)
            self.assertEqual(job["spec"]["backoffLimit"],0)
            spec = job["spec"]["template"]["spec"]
            self.assertFalse(spec["automountServiceAccountToken"])
            container = spec["containers"][0]
            self.assertEqual(container["image"], b.IMAGE)
            self.assertEqual(container["securityContext"]["capabilities"]["drop"],["ALL"])
            self.assertNotIn("hostNetwork", spec)
            self.assertFalse(any("hostPath" in v for v in spec["volumes"]))
            self.assertEqual(spec["serviceAccountName"] == "trg-collector",role == "seal")
        self.assertFalse(render.policy(cfg,"a")["spec"]["ingress"])
        self.assertEqual(len(render.policy(cfg,"b")["spec"]["ingress"]),1)


if __name__ == "__main__":
    unittest.main()
