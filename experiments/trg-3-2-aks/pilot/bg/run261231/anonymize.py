"""Copie publiable des preuves brutes. Aucun fichier brut n'est modifié.

usage: anonymize.py SORTIE ENTREE [ENTREE ...]

ENTREE est un répertoire de preuves ou un fichier. Les correspondances sont communes à toutes
les entrées, pour que les identités restent comparables d'un fichier à l'autre. Les condensats
d'image, les horodatages et les durées sont conservés.
"""
import gzip
import hashlib
import re
import sys
from pathlib import Path

KEEP_IP = {"0.0.0.0", "127.0.0.1", "169.254.169.254", "168.63.129.16", "255.255.255.255"}
LARGE = 200_000
maps = {}


def alias(kind, value):
    table = maps.setdefault(kind, {})
    return table.setdefault(value, "%s-%d" % (kind, len(table) + 1))


RULES = [
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", lambda m: "<cle-retiree>"),
    (r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", lambda m: "<certificat>"),
    (r"LS0tLS1CRUdJTi[A-Za-z0-9+/=]{40,}", lambda m: "<certificat-base64>"),
    (r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", lambda m: "<jeton-retire>"),
    # Avis signés encodés en base64 : ils contiennent des identifiants. Seul leur condensat reste.
    (r"eyJ[A-Za-z0-9+/_-]{60,}={0,2}", lambda m: "<base64-json:%s>" % hashlib.sha256(m[0].encode()).hexdigest()[:16]),
    (r"(?<![\w:])fe80::[0-9a-f:]+", lambda m: alias("ipv6", m[0])),
    (r"[a-z0-9][a-z0-9.-]*\.azmk8s\.io", lambda m: "api-aks"),
    (r"trg31ing[0-9]+\.azurecr\.io", lambda m: "registre.example"),
    (r"aks-system-[0-9]+-vmss00000([01])", lambda m: "noeud-" + "ab"[int(m[1])]),
    (r"(containerd://)([0-9a-f]{64})", lambda m: m[1] + alias("conteneur", m[2])),
    (r"cri-containerd-([0-9a-f]{64})", lambda m: "cri-containerd-" + alias("conteneur", m[1])),
    (r"(?<![0-9a-fA-F-])[0-9a-f]{8}([-_])[0-9a-f]{4}\1[0-9a-f]{4}\1[0-9a-f]{4}\1[0-9a-f]{12}(?![0-9a-fA-F-])",
     lambda m: alias("uid", m[0].replace("_", "-"))),
    (r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",
     lambda m: m[0] if m[0] in KEEP_IP else alias("ip", m[0])),
    (r"[\w.+-]+@[\w-]+\.[a-z]{2,}", lambda m: "<adresse>"),
]


def clean(text):
    for pattern, repl in RULES:
        text = re.sub(pattern, repl, text, flags=re.S)
    return text


def main():
    out = Path(sys.argv[1])
    for source in map(Path, sys.argv[2:]):
        files = sorted(p for p in source.rglob("*") if p.is_file()) if source.is_dir() else [source]
        for path in files:
            raw = path.read_bytes()
            if path.suffix == ".gz":
                raw, path_out = gzip.decompress(raw), path.with_suffix("")
            else:
                path_out = path
            text = clean(raw.decode("utf-8", "replace"))
            rel = path_out.relative_to(source) if source.is_dir() else Path(path_out.name)
            target = out / (source.name if source.is_dir() else "") / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            data = text.encode()
            if len(data) > LARGE:
                target = target.with_name(target.name + ".gz")
                data = gzip.compress(data, mtime=0)
            target.write_bytes(data)
    print({kind: len(table) for kind, table in maps.items()})


if __name__ == "__main__":
    main()
