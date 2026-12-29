"""Import borné des sources publiques du plan dans la cible Azure uniquement."""
import argparse
import hashlib
import http.client
import io
import os
from pathlib import Path
import runpy
import ssl
from contextlib import redirect_stdout

HOST = "raw.githubusercontent.com"
ROOT = "/ihsenalaya/trust-revocation-gap/"
MAX_BYTES = 2 * 1024 * 1024


def source_list():
    # Même source locale que l'option --sources, aucun programme du dépôt exécuté.
    module = runpy.run_path(str(Path(__file__).with_name("build.py")))
    stream = io.StringIO()
    with redirect_stdout(stream):
        module["cli"](["--sources"])
    expected = module["INPUTS"]
    rows = [line.split("\t") for line in stream.getvalue().splitlines()]
    if rows != [list(parts[:3]) for parts in expected.values()] or len(rows) != 26:
        raise ValueError("inventaire incohérent")
    return expected


def receive(commit, path):
    conn = http.client.HTTPSConnection(HOST, timeout=30, context=ssl.create_default_context())
    try:
        conn.request("GET", ROOT + commit + "/" + path,
                     headers={"Accept-Encoding": "identity", "User-Agent": "TRG-Plan-Import/1"})
        response = conn.getresponse()
        if response.status != 200 or response.getheader("Content-Encoding", "identity") != "identity":
            raise ValueError("source publique indisponible, statut HTTP " + str(response.status))
        data = response.read(MAX_BYTES + 1)
        if not 0 < len(data) <= MAX_BYTES:
            raise ValueError("taille source")
        return data
    finally:
        conn.close()


def verify(data, oid, digest):
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("SHA-256 source")
    obj = b"blob " + str(len(data)).encode() + b"\0" + data
    if hashlib.sha1(obj, usedforsecurity=False).hexdigest() != oid:
        raise ValueError("identité objet Git")


def main():
    parser = argparse.ArgumentParser(description="26 sources gelées, destination Azure neuve")
    parser.add_argument("destination", type=Path)
    opt = parser.parse_args()
    # La garde du gestionnaire Azure reste obligatoire. Ce marqueur évite un lancement accidentel.
    if os.name != "posix" or os.environ.get("TRG_PLAN_IMPORT_AZURE") != "1":
        parser.error("réservé à la cible Azure admise")
    inventory = source_list()
    opt.destination.mkdir(mode=0o700, exist_ok=False)
    for key, (commit, name, oid, digest) in inventory.items():
        dest = opt.destination / commit / name
        if not dest.resolve().is_relative_to(opt.destination.resolve()):
            raise ValueError("chemin hors inventaire")
        data = receive(commit, name)
        verify(data, oid, digest)
        dest.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with dest.open("xb") as file:
            file.write(data)
        print(key, digest, flush=True)


if __name__ == "__main__":
    main()
