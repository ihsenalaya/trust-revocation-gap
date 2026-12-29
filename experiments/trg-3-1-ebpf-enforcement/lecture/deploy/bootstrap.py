"""À exécuter hors du dépôt, sur un répertoire privé neuf. Aucune connexion au cluster."""
import os,base64,json,sys
from pathlib import Path
from datetime import datetime,timezone,timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from cryptography.hazmat.primitives import serialization as ser,hashes
from cryptography.hazmat.primitives.asymmetric import ed25519,ec
def b64(b):return base64.b64encode(b).decode()
def cert(key,cn,parent=None):
    n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)])
    now=datetime.now(timezone.utc)
    b=x509.CertificateBuilder().subject_name(n).issuer_name(parent.subject if parent else n)
    b=b.serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=2))
    b=b.public_key(key.public_key()).add_extension(x509.BasicConstraints(ca=not parent,path_length=None),critical=True)
    if parent:
        b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]),False).add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False)
    return b.sign(ca,hashes.SHA256())
def secret(name,data,typ):
    return dict(apiVersion='v1',kind='Secret',immutable=True,metadata=dict(namespace='trg31-system',name='trg31-'+name),type=typ,data=data)
if __name__=='__main__':
    os.umask(0o077)
    images=json.loads(Path(sys.argv[1]).read_bytes())['images']
    d=Path(sys.argv[2])
    d.mkdir(mode=0o700)
    ca,key=(ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    root=cert(ca,'trg31-test')
    tls=cert(key,'webhook.trg31-system.svc',root)
    tls.verify_directly_issued_by(root)
    source=ed25519.Ed25519PrivateKey.generate()
    gov=secret('tls',{'tls.crt':b64(tls.public_bytes(ser.Encoding.PEM)),
        'tls.key':b64(key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))},'kubernetes.io/tls')
    src=secret('signer',{'seed':b64(source.private_bytes_raw())},'Opaque')
    (d/'secrets.json').write_text(json.dumps(dict(apiVersion='v1',kind='List',items=[gov,src])))
    (d/'settings.json').write_text(json.dumps(dict(images=images,signer_public=b64(source.public_key().public_bytes_raw()),
        webhook_ca=b64(root.public_bytes(ser.Encoding.PEM)))))
