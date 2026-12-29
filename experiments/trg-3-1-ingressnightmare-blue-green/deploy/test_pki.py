# SPDX-License-Identifier: Apache-2.0
"""Offline TLS tests via MemoryBIO. No sockets or Kubernetes client."""
import base64
import json
import runpy
import ssl
import stat
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519

pki = runpy.run_path(str(Path(__file__).with_name("pki.py")))
decode = base64.b64decode


def handshake(tmp, host, ca, cert, key):
    # load_cert_chain needs PEM files. They stay under the 0700 test directory.
    crtfile, keyfile = tmp / "cert.pem", tmp / "key.pem"
    for path, data in ((crtfile, cert), (keyfile, key)):
        path.touch(mode=0o600)
        path.write_bytes(data)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = ssl.TLSVersion.TLSv1_3
    server.load_cert_chain(crtfile, keyfile)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cadata=ca.decode("ascii"))
    ci, co, si, so = (ssl.MemoryBIO() for _ in range(4))
    c = client.wrap_bio(ci, co, server_hostname=host)
    s = server.wrap_bio(si, so, server_side=True)
    for _ in range(10):
        done = True
        for endpoint, output, target in ((c, co, si), (s, so, ci)):
            try:
                endpoint.do_handshake()
            except ssl.SSLWantReadError:
                done = False
            if output.pending:
                target.write(output.read())
        if done:
            return c.version()
    raise AssertionError("incomplete handshake")


class LocalPKI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.dest = self.tmp / "private"
        pki["generate"](self.dest)
        self.public = json.loads((self.dest / "config.json").read_bytes())
        self.secrets = {o["metadata"]["name"]: o for o in json.loads((self.dest / "secrets.json").read_bytes())}

    def test_isolation(self):
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o700)
        self.assertEqual({stat.S_IMODE(p.stat().st_mode) for p in self.dest.iterdir()}, {0o600})
        self.assertEqual(set(self.public), {"key", "blue_ca", "green_ca", "guard_ca"})
        self.assertEqual({p.name for p in self.dest.iterdir()},
                         {"config.json", "seed.ed25519", "secrets.json", "ingress-ca.crt"})
        seed = (self.dest / "seed.ed25519").read_bytes()
        key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        pub = ed25519.Ed25519PublicKey.from_public_bytes(decode(self.public["key"]))
        pub.verify(key.sign(b"scope"), b"scope")
        with self.assertRaises(FileExistsError):
            pki["generate"](self.dest)
        other = self.tmp / "other"
        pki["generate"](other)
        self.assertNotEqual(seed, (other / "seed.ed25519").read_bytes())
        self.assertNotEqual((other / "config.json").read_bytes(), (self.dest / "config.json").read_bytes())
        for data in self.public["guard_ca"], self.public["blue_ca"], self.public["green_ca"]:
            self.assertTrue(x509.load_pem_x509_certificate(decode(data)).extensions.get_extension_for_class(x509.BasicConstraints).value.ca)

    def test_tls_and_names(self):
        shop = (self.dest / "ingress-ca.crt").read_bytes()
        roots = {i: decode(self.public[i + "_ca"]) for i in ("blue", "green", "guard")}
        self.assertEqual(len(set(roots.values()) | {shop}), 4)
        self.assertEqual(set(self.secrets), {"blue-tls", "green-tls", "proxy-tls", "guard-tls",
                                             "blue-validation", "green-validation"})
        keys = set()
        for name, obj in self.secrets.items():
            side = name.split("-")[0]
            val = name.endswith("-validation")
            namespace = "trg31-bg-system" if side == "guard" else "trg31-bg"
            self.assertEqual(obj["metadata"]["namespace"], namespace)
            if val or side == "guard":
                srv = name if val else "guard"
                host = f"{srv}.{namespace}.svc"
                ca = roots[side]
            else:
                host = "shop.trg.invalid"
                ca = shop
            self.assertEqual(obj["type"], "Opaque" if val else "kubernetes.io/tls")
            fields = ("cert", "key") if val else ("tls.crt", "tls.key")
            data = obj["data"]
            cert, key = [decode(data[k]) for k in fields]
            keys.add(key)
            self.assertEqual(handshake(self.tmp, host, ca, cert, key), "TLSv1.3")
            with self.assertRaises(ssl.SSLCertVerificationError):
                handshake(self.tmp, "other.trg.invalid", ca, cert, key)
            with self.assertRaises(ssl.SSLCertVerificationError):
                handshake(self.tmp, host, shop if ca != shop else roots["blue"], cert, key)
        self.assertEqual(len(keys), 6)
        self.assertEqual(decode(self.secrets["proxy-tls"]["data"]["ingress-ca.crt"]), shop)


if __name__ == "__main__":
    unittest.main()
