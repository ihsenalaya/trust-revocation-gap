"""Replay P2 3.0 offline into an empty working directory. No cluster import."""
from pathlib import Path
import argparse
import hashlib
import os
import subprocess
import sys

HERE=Path(__file__).resolve().parent


def check(ok):
    if not ok:
        raise ValueError("P2 mismatch")


def run(public,out):
    public=public.resolve()
    out=out.resolve()
    check(not out.is_relative_to(HERE) and not out.is_relative_to(public))
    out.mkdir(mode=0o700,exist_ok=False)
    for entry in (HERE/"PINS.sha256").read_text().splitlines():
        sha,name=entry.split("  ",1)
        p=HERE/name
        check(p.resolve()==p and p.is_relative_to(HERE) and hashlib.sha256(p.read_bytes()).hexdigest()==sha)
    def call(file,*args):
        subprocess.run([sys.executable,"-I","-B",HERE/file,*args],check=True,
                       cwd=out,env={**os.environ,"TMPDIR":str(out),"PYTHONDONTWRITEBYTECODE":"1"})
    call("apply30.py",public,out/"patched")
    call("test_archive.py",out/"patched")
    call("test_study30.py")
    call("diagnostic25.py",public,out/"history")
    call("study30.py",out/"history",out/"design")
    for folder in ("history","design"):
        check({p.name:p.read_bytes() for p in (out/folder).iterdir()}==
              {p.name:p.read_bytes() for p in (HERE/folder).iterdir()})
    print("P2 · 2.5 vérifiée, archives et tests conformes, tableaux reproduits. Aucune acquisition 3.0.")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("public25",type=Path)
    parser.add_argument("new_workspace",type=Path)
    args=parser.parse_args()
    run(args.public25,args.new_workspace)
