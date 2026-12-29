"""Contrôle hors ligne de la livraison RQ1 partielle, sans modification des pièces."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile


BASE=Path(__file__).resolve().parent


def require(condition,reason):
    if not condition:
        raise ValueError(reason)


def files(root):
    paths={}
    for path in root.rglob("*"):
        require(not path.is_symlink(),"lien inattendu")
        if path.is_file() and "__pycache__" not in path.parts:
            paths[path.relative_to(root).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
    return paths


def integrity():
    expected={}
    for line in (BASE/"EMPREINTES.sha256").read_text().splitlines():
        digest,name=line.split("  ",1)
        require(name not in expected,"nom en double")
        expected[name]=digest
    actual=files(BASE)
    del actual["EMPREINTES.sha256"]
    require(actual==expected,"livraison différente")


def run(script,*args):
    subprocess.run([sys.executable,"-I","-B",script,*args],cwd=BASE,check=True)


def main():
    integrity()
    run("test_instrument.py")
    run("test_rejeu.py","--partiel")
    with tempfile.TemporaryDirectory(prefix="controle-rq1-") as tmp:
        target=Path(tmp)/"sortie"
        run("analyse.py",str(target),"--partiel")
        live=files(target)
        require(len(live)==13 and live==files(BASE/"resultats"),"sorties différentes")
    integrity()
    print("RQ1 conforme. 26 tests et 13 fichiers recalculés. Cohorte partielle, 39 appels sur 528.")


if __name__=="__main__":
    main()
