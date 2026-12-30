"""Synthetic fixtures only. No cluster, no durable key or experimental data."""
import base64
import copy
from pathlib import Path
import sys
import unittest
import uuid
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

sys.path.insert(0,str(Path(__file__).parent.resolve()))
import render as r
import replay


def uid(n):
    return str(uuid.UUID(int=n))


def encode(b):
    return base64.b64encode(b).decode()


def public(k):
    return encode(k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))


def source():
    signer, sensor = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    plan=dict(version=r.VERSION,registry="trg31test.azurecr.io",attempt="v32demo",unit="p1-long-01",
              cluster_uid=uid(1),namespace_uid=uid(2),nodes=["aks-a","aks-b"])
    cfg=dict(ClusterUID=uid(1),NamespaceUID=uid(2),Namespace="trg31-hc-u",Workload="p14-work",
             Image=plan["registry"]+"/trg/p5@"+r.DIGEST,Backend="B",JournalNamespace="trg31-hc-a",
             JournalName="p14-v32demo",JournalUID=uid(3),PublicKeyB64=public(signer),SourceKeyB64=public(sensor))
    scope=r.scope_hash(cfg)
    rv="bootstrap"
    dep,ata=uid(4),uid(5)
    doc=dict(plan=plan,scope32=cfg,uids=[dep,ata],bootstrap32=rv,commits32=[],signed=[],unused="private-test-only")
    for i,verb in enumerate(("grant","revoke"),1):
        issued=f"2026-01-01T00:00:0{i}Z"
        version=r.ts(issued)
        status="trusted" if i==1 else "revoked"
        message=dict(subject=cfg["Image"],issued_at=issued,version=version,status=status,
                     reason=f"TRG32/v1:{scope}:{ata}:{dep}:{verb}")
        raw=r.compact(message)
        proof=dict(payload_sha256=r.sha(raw),payload_b64=encode(raw),statement=message,
                   signature_b64=encode(sensor.sign(raw)),signing_key_b64=public(sensor))
        doc["signed"].append([None,None,proof])
        binding=dict(Backend="B",AssessmentUID=ata,WorkloadUID=dep,Image=cfg["Image"],SpecHash="a"*64)
        rec=dict(Binding=binding,Generation=i,Version=version,Issued=issued,
                 Decided=issued[:-1]+".001Z",Expires=f"2026-01-01T00:00:0{i+3}Z",
                 Digest=r.sha(raw),KeyPin=r.sha(r.compact(public(sensor))),State=status.upper(),
                 Action="" if i==1 else "evict")
        body=r.compact(rec)
        envelope=dict(record=body.decode(),signature=encode(signer.sign(b"TRG32/decision/v1\n"+scope.encode()+b"\n"+body)))
        entry=dict(previous_rv=rv,rv="rv"+str(i),event="trg32_journal_commit",scope_sha256=scope,
                   uid=uid(3),generation=i,record_sha256=r.sha(body),data=envelope)
        doc["commits32"].append([None,entry])
        rv=entry["rv"]
    snap=dict(uid=uid(3),rv=rv,data=envelope)
    doc["terminal32"]=[snap,dict(data={"record":body.decode()}),dict(data={"state":"REVOKED","generation":"2"}),snap]
    return doc


def bundle(raw):
    return r.render(raw,"trg32-read-01","1"*64,uid(6),["aks-a","aks-b"],[uid(7),uid(8)],[uid(9),uid(10)])


def receipt(b):
    out=dict(schema="trg32-reader-receipt/v1",exit=0,run=b["run"],bundle_sha256=r.sha(r.compact(b)),created=[],rows=[])
    snap=dict(uid=b["journal_uid"],rv=b["rv"],data=b["final"])
    for i,s in enumerate(b["readers"]):
        pod=s["pod"]
        buf=r.b64(pod["spec"]["containers"][0]["env"][-1]["value"])
        q=r.parse(buf)
        a=dict(name=pod["metadata"]["name"],uid=uid(11+i))
        out["created"].append(a)
        v=dict(schema="trg32-decision-reader/v1",verdict="PASS",pod_uid=a["uid"],run=b["run"],
               scope_sha256=r.scope_hash(q["Scope"]),checked_utc=f"2026-01-02T00:00:0{i}.1Z",
               input_sha256=r.sha(buf),rv_sha256=r.sha(b["rv"].encode()),node_sha256=r.sha(s["node"].encode()),
               boot_sha256=r.sha(s["boot"].encode()),old_generation=1,generation=2,
               old_sha256=r.sha(q["Old"]["record"].encode()),withdrawal_sha256=q["WithdrawalSHA256"],
               old_valid_at_issue=True,old_fresh_now=False,live_revocation_authenticated=True,
               mismatch_rejected=True,replay_rejected=True,withdrawal_disallows=True)
        out["rows"].append(dict(**a,worker=s["node"],runtime="containerd://"+str(i)*64,image=b["image"],
                                phase="Succeeded",exit_code=0,restarts=0,before=snap,after=copy.deepcopy(snap),
                                started=f"2026-01-02T00:00:0{i}Z",finished=f"2026-01-02T00:00:0{i}Z",reading=v))
    return out


class Pair(unittest.TestCase):
    def setUp(self):
        self.raw=r.compact(source())
        self.b=bundle(self.raw)
        self.report=receipt(self.b)

    def verify(self):
        return replay.evaluate(r.compact(self.b),r.compact(self.report),self.raw)

    def test_scoped(self):
        self.assertNotIn(b"private-test-only",r.compact(self.b))
        out=self.verify()
        self.assertTrue(out["source_rebuilt"])
        self.assertEqual((out["verdict"],out["api_admission"]),("PASS","NOT_RUN"))

    def test_unexpected_acceptance_kept(self):
        p=self.report["rows"][0]
        p.update(phase="Failed",exit_code=1)
        p["reading"].update(verdict="FAIL",replay_rejected=False)
        self.assertEqual(self.verify()["verdict"],"FAIL")

    def test_reject_incomplete_or_inconsistent(self):
        for fault in ("hash","pod","boot","clock","restart","runtime","image","signature","rv","empty","spoof"):
            with self.subTest(fault=fault):
                self.report=receipt(self.b)
                q=self.report
                a,p=q["rows"]
                if fault=="hash": q["bundle_sha256"]="0"*64
                if fault=="pod": p["uid"]=q["created"][1]["uid"]=p["reading"]["pod_uid"]=a["uid"]
                if fault=="boot": p["reading"]["boot_sha256"]=a["reading"]["boot_sha256"]
                if fault=="clock": p["reading"]["checked_utc"]=a["reading"]["checked_utc"]
                if fault=="restart": p["restarts"]=1
                if fault=="runtime": p["runtime"]=a["runtime"]
                if fault=="image": p["image"]="other.invalid/image@"+a["image"].split("@")[1]
                if fault=="signature": p["after"]["data"]["signature"]="bad"
                if fault=="rv": p["after"]["rv"]="new"
                if fault=="empty": q["rows"].pop()
                if fault=="spoof": p["reading"]["mismatch_rejected"]=False
                with self.assertRaises(ValueError):
                    self.verify()

    def test_source(self):
        for fault in ("key","rv","source","generation","rollback","parent"):
            with self.subTest(fault=fault):
                d=r.parse(self.raw)
                e=d["commits32"][0][1]
                if fault=="key": e["data"]["signature"]=encode(b"z"*64)
                if fault=="rv": e["rv"]=e["previous_rv"]
                if fault=="source": d["signed"][1][2]["signature_b64"]=encode(b"z"*64)
                if fault=="generation":e["generation"]=3
                if fault=="rollback":d["commits32"].pop()
                if fault=="parent":d["plan"]["version"]="other"
                with self.assertRaises((ValueError,InvalidSignature)):
                    bundle(r.compact(d))

    def test_manifest(self):
        self.b["readers"][0]["pod"]["spec"]["automountServiceAccountToken"]=True
        self.report=receipt(self.b)
        with self.assertRaises(ValueError):
            replay.evaluate(r.compact(self.b),r.compact(self.report))


if __name__=="__main__":
    unittest.main()
