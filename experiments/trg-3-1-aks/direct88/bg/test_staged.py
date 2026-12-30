"""Only offline synthetic PKI roots in process memory, no private key export."""
import argparse
import base64
import datetime
from pathlib import Path
import sys
import unittest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
sys.path.insert(0,str(Path(__file__).resolve().parent))
import staged as s
import prepare as p


def public_config(arm):
    def enc(b):
        return base64.b64encode(b).decode("ascii")
    key=ed25519.Ed25519PrivateKey.generate()
    out=dict(arm=arm,run="test-bg",key=enc(key.public_key().public_bytes(
        serialization.Encoding.Raw,serialization.PublicFormat.Raw)))
    t=datetime.datetime.now(datetime.timezone.utc)
    for k in ("blue_ca","green_ca","guard_ca"):
        pk=ed25519.Ed25519PrivateKey.generate()
        n=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"test-"+k)])
        cert=(x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(pk.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(t)
              .not_valid_after(t+datetime.timedelta(hours=1))
              .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).sign(pk,None))
        out[k]=enc(cert.public_bytes(serialization.Encoding.PEM))
    return out


class Parent(unittest.TestCase):
    def test_arms(self):
        for arm in ("R","E"):
            x=s.render(repo,"trg31example.azurecr.io",public_config(arm))
            standby=x["standby"]
            self.assertEqual({v["kind"] for v in standby},{"Deployment","ServiceAccount","ConfigMap","Service"})
            deployments=[v for v in standby if v["kind"]=="Deployment"]
            self.assertEqual(len(deployments),6)
            self.assertTrue(all(v["spec"]["replicas"]==0 for v in deployments))
            self.assertTrue(all(v["spec"]["template"]["metadata"]["labels"][p.RUN]=="test-bg" for v in deployments))
            agent,=[v for v in x["deferred"] if v["kind"]=="DaemonSet"]
            env={v["name"]:v.get("value") for v in agent["spec"]["template"]["spec"]["containers"][0]["env"]}
            self.assertEqual(env["TRG_BG_BACKEND"],arm)
            self.assertEqual(len([v for v in x["deferred"] if v["kind"]=="ValidatingWebhookConfiguration"]),2)

    def test_no_private_input(self):
        cfg=public_config("E")
        cfg.update(secret="unexpected")
        with self.assertRaises(ValueError):
            s.render(repo,"trg31example.azurecr.io",cfg)

    def test_distinct_roots(self):
        cfg=public_config("R")
        cfg["blue_ca"]=cfg["green_ca"]
        with self.assertRaises(ValueError):
            s.render(repo,"trg31example.azurecr.io",cfg)


if __name__=="__main__":
    arg=argparse.ArgumentParser()
    arg.add_argument("--repo",type=Path,required=True)
    repo=arg.parse_args().repo
    unittest.main(argv=[sys.argv[0]])
