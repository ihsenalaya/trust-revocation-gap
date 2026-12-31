"""Synthetic tests of the immutable proof checks. No traffic and no cluster calls."""
import base64
import hashlib
from pathlib import Path
import sys
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0,str(Path(__file__).resolve().parent))
import replay as p
from render import render

class Check(unittest.TestCase):
    def setUp(self):
        self.sk=Ed25519PrivateKey.generate()
        def key(sk):
            return base64.b64encode(sk.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode()
        self.k=dict(TRG32_CLUSTER_UID="cluster",TRG32_NAMESPACE_UID="nsuid",TRG31_NAMESPACE="trg31-hc-u",TRG31_WORKLOAD="target",
             TRG31_IMAGE="test.azurecr.io/trg/d32-link@"+p.PIN,TRG32_JOURNAL_NAMESPACE="trg31-hc-a",TRG32_JOURNAL_NAME="journal",
             TRG32_JOURNAL_UID="journaluid",TRG32_PUBLIC_KEY_B64=key(self.sk),TRG32_SOURCE_KEY_B64=key(Ed25519PrivateKey.generate()),
             TRG32_ASSESSMENT_UID="ata",TRG32_WORKLOAD_UID="dep")
        self.scope=p.scope_hash(self.k)
    def sample(self,state="REVOKED",mutant=False):
        issued="2026-12-30T12:00:00.123456789Z"
        reason="TRG32/v1:"+self.scope+":ata:dep:"+("revoke" if state=="REVOKED" else "grant")
        src=dict(subject=self.k["TRG31_IMAGE"],status=state.lower(),version=p.stamp(issued),issued_at=issued,reason=reason)
        r=dict(Binding=dict(Backend="C",AssessmentUID="ata",WorkloadUID="dep",Image=self.k["TRG31_IMAGE"],SpecHash=hashlib.sha256(b"a").hexdigest()),
            Generation=12,Version=p.stamp(issued),Issued=issued,Decided="2026-12-30T12:00:01.123456789Z",Expires="2026-12-30T12:00:12Z",
            Digest=p.digest(p.canonical(src)),KeyPin=p.digest(p.canonical(self.k["TRG32_SOURCE_KEY_B64"])),State=state,
            Action="quarantine" if state=="REVOKED" else "")
        if mutant:r["Binding"]["WorkloadUID"]="replacement"
        raw=p.canonical(r)
        sig=self.sk.sign(("TRG32/decision/v1\n"+self.scope+"\n"+raw).encode())
        return dict(scope_sha256=self.scope,uid="journaluid",generation=12,record_sha256=p.digest(raw),
             data=dict(record=raw,signature=base64.b64encode(sig).decode()))
    def test_decision(self):
        self.assertEqual(p.signed(self.k,self.sample())[1],"revoke")
        self.assertEqual(p.signed(self.k,self.sample("TRUSTED"))[1],"grant")
    def test_tampering(self):
        doc=self.sample()
        doc["data"]["signature"]=base64.b64encode(bytes(64)).decode()
        with self.assertRaises(InvalidSignature):p.signed(self.k,doc)
        with self.assertRaises(ValueError):p.signed(self.k,self.sample(mutant=True))
        with self.assertRaises(ValueError):p.signed(dict(self.k,TRG32_CLUSTER_UID="other"),self.sample())
    def test_manifest(self):
        b=(p.digest("sample")+"  ./source.log\n").encode()
        files={"source.log":b"sample","SHA256SUMS":b}
        p.manifest(files,p.digest(b))
        with self.assertRaises(ValueError):p.manifest({**files,"source.log":b"altered"},p.digest(b))
        with self.assertRaises(ValueError):p.manifest(dict(files,other=b""),p.digest(b))
        with self.assertRaises(ValueError):p.parse('{"a":1,"a":2}')
    def test_render(self):
        for slot in ("a","u"):
            c=render("trg32-link-"+slot+"-01","aks-test","test.azurecr.io",p.PIN)
            self.assertNotEqual(c["ns"],c["sys"])
            self.assertEqual({"trg31-hc-u","trg31-hc-a"},{c["ns"],c["sys"]})
            self.assertNotIn("hostPath",p.canonical(c))
            self.assertNotIn("ClusterRole",p.canonical(c))
            for k in ("witness","client","source","control"):
                self.assertEqual(c[k]["spec"]["automountServiceAccountToken"],k=="control")
            dep,=[o for o in c["setup"] if o["kind"]=="Deployment"]
            self.assertEqual(dep["spec"]["replicas"],0)
            s=dep["spec"]["template"]["spec"]
            self.assertFalse(s["automountServiceAccountToken"])
            self.assertEqual(s["containers"][0]["securityContext"]["capabilities"]["add"],["NET_ADMIN","BPF"])
            self.assertEqual(s["initContainers"][0]["securityContext"]["capabilities"],{"drop":["ALL"]})
            self.assertTrue(s["containers"][0]["volumeMounts"][0]["readOnly"])
            self.assertEqual(s["volumes"][0]["emptyDir"]["medium"],"Memory")
if __name__=="__main__":unittest.main()
