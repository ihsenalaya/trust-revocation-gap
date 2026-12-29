#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Offline short-lived lab certificates. No deployment, network or key logging.

Run /usr/bin/python3 -I -B deploy/pki.py NEW_PRIVATE_DIRECTORY.
Use an owned private parent, preferably on tmpfs. The directory must never
be distributed, committed, mounted in a workload or included in a build.
config.json contains public parameters. secrets.json is the private list
of Kubernetes Secret objects. seed.ed25519 stays with the external issuer.
ingress-ca.crt is the verifier for shop.trg.invalid. Recreate per run.
"""
import base64
import datetime as dt
import json
import os
from pathlib import Path
import stat
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


NS, SYS = "trg31-bg", "trg31-bg-system"
SHOP = "shop.trg.invalid"
PUBLIC = Path(__file__).resolve().parents[1]
DAY = dt.timedelta(days=1)


def b64(value):
    return base64.b64encode(value).decode("ascii")


def certificate(now, name, issuer=None):
    """Issue a single server SAN or a self-signed CA, with no external URLs."""
    ca = issuer is None
    private = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    signer = private if ca else issuer[0]
    builder = (x509.CertificateBuilder()
               .subject_name(subject).issuer_name(subject if ca else issuer[1].subject)
               .public_key(private.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - dt.timedelta(minutes=1))
               .not_valid_after(now + DAY)
               .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
               .add_extension(x509.KeyUsage(digital_signature=not ca, content_commitment=False,
                                             key_encipherment=False, data_encipherment=False,
                                             key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                                             encipher_only=False, decipher_only=False), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(private.public_key()), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False))
    if not ca:
        builder = (builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    return private, builder.sign(signer, hashes.SHA256())


def secret(now, ns, name, host, authority, *, validation=False, proxy=False):
    key, cert = certificate(now, host, authority)
    fields = ("cert", "key") if validation else ("tls.crt", "tls.key")
    data = {fields[0]: b64(cert.public_bytes(ser.Encoding.PEM)),
            fields[1]: b64(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))}
    if proxy:
        data["ingress-ca.crt"] = b64(authority[1].public_bytes(ser.Encoding.PEM))
    return dict(apiVersion="v1", kind="Secret", metadata=dict(namespace=ns, name=name),
                type="Opaque" if validation else "kubernetes.io/tls", immutable=True, data=data)


def _write(root, name, data):
    fd = os.open(root / name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def generate(directory):
    dest = Path(directory)
    parent = dest.parent.resolve(strict=True)
    st = parent.stat()
    if (dest.name in ("", ".", "..") or parent == PUBLIC or PUBLIC in parent.parents
            or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid()
            or st.st_mode & 0o022):
        raise ValueError("use an owned private parent outside the public directory")
    root = parent / dest.name
    root.mkdir(mode=0o700)
    now = dt.datetime.now(dt.timezone.utc)
    issuer = ed25519.Ed25519PrivateKey.generate()
    cfg = dict(key=b64(issuer.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)))
    objects = []
    for side in ("guard", "blue", "green"):
        ca = certificate(now, "TRG31 laboratory " + side)
        cfg[side + "_ca"] = b64(ca[1].public_bytes(ser.Encoding.PEM))
        guard = side == "guard"
        ns = SYS if guard else NS
        svc = side if guard else side + "-validation"
        objects.append(secret(now, ns, "guard-tls" if guard else svc, f"{svc}.{ns}.svc", ca,
                              validation=not guard))
    shop = certificate(now, "TRG31 laboratory shop")
    for role in ("blue", "green", "proxy"):
        objects.append(secret(now, NS, role + "-tls", SHOP, shop, proxy=role == "proxy"))
    _write(root, "seed.ed25519", issuer.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()))
    _write(root, "ingress-ca.crt", shop[1].public_bytes(ser.Encoding.PEM))
    _write(root, "secrets.json", (json.dumps(objects, sort_keys=True) + "\n").encode())
    # Last file signals completion. Never reuse a partially written set.
    _write(root, "config.json", (json.dumps(cfg, sort_keys=True) + "\n").encode())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("pki.py NEW_PRIVATE_DIRECTORY")
    try:
        generate(sys.argv[1])
    except Exception:
        sys.exit("PKI incomplete. Discard any partial set securely.")
