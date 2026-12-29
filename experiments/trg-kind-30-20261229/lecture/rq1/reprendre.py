"""Ajouter uniquement les demandes non entamées après l’arrêt pour capacité."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import commun as c
import collecter as q

PREFIX="0761f43845f6c744e8f45ba4505413a183fb3768ec9fc8f8eb1f35e372196f2a"
SELECTION="93bca09de1603c14c6d991286cffa354f329994da71b76bf1cf48c4888b5358d"
GEL="17b115d8ec85aeb94528ae37bedf8ab5bc1abf276609fad24d85a1cac7292c7e"
MIN=1200*1024**2
COUNT=39


def verify_prefix(source):
    gel=(c.BASE/"gel.sha256").read_bytes()
    c.require(c.sha(gel)==GEL,"gel initial différent")
    for line in gel.decode().splitlines():
        pin,file=line.split("  ",1)
        c.require(pin==c.sha((c.BASE/file).read_bytes()),"instrument initial différent")
    raw=(source/"observations.jsonl").read_bytes()
    selection=(source/"selection.json").read_bytes()
    c.require(c.sha(raw)==PREFIX and c.sha(selection)==SELECTION,"préfixe ou sélection altéré")
    rows=list(map(json.loads,raw.splitlines()))
    c.require(len(rows)==COUNT and raw.endswith(b"\n"),"préfixe incomplet")
    sample,pin=c.freeze_sample(rows[:24],c.previous())
    c.require(len(sample)==480 and pin==SELECTION,"sélection différente")
    calls=[("ghsa",m,[]) for m in c.MONTHS]+list(c.schedule(sample))
    c.require(len(calls)==528,"population incorrecte")
    for i,x in enumerate(rows):
        c.require(x["seq"]==i+1 and (x["source"],x["month"],x["ids"])==calls[i]
            and x["state"]=="ok" and x["code"]==200 and not x["quota_stop"],"appel antérieur incertain")
    return raw, selection, rows, calls[COUNT:]


def capacity():
    return int(subprocess.check_output(["/usr/bin/df","-B1","--output=avail","/mnt/c"],
               text=True,timeout=8).splitlines()[-1].strip())


def gate(journal,after,read=capacity,sleep=time.sleep):
    free=read()
    if free<MIN:
        q.commit(journal,dict(event="pause",utc=q.clock(),after=after,available_bytes=free))
        while free<MIN:
            sleep(20)
            free=read()
        q.commit(journal,dict(event="retour",utc=q.clock(),after=after,available_bytes=free))
    return free


def resume(source,dest):
    cfg=c.protocol()
    raw,selection,rows,suffix=verify_prefix(source)
    c.require(capacity()>=MIN,"capacité hôte insuffisante")
    dest.mkdir(mode=0o700,parents=False,exist_ok=False)
    print("This product uses the NVD API but is not endorsed or certified by the NVD.",flush=True)
    (dest/"selection.json").write_bytes(selection)
    with (dest/"interruptions.jsonl").open("x") as journal, (dest/"observations.jsonl").open("x") as out:
        q.commit(journal,dict(event="interruption",after=COUNT,utc="2026-12-29T19:13:49+00:00",
                             cause="capacite",host_available_MiB=1111,prefix=PREFIX,selection=SELECTION))
        out.write(raw.decode())
        out.flush()
        os.fsync(out.fileno())
        q.commit(journal,dict(event="suite",after=COUNT,utc=q.clock(),available_bytes=capacity()))
        def checked(row,limits):
            free=gate(journal,row["seq"]-1)
            q.commit(journal,dict(event="avant_appel",seq=row["seq"],utc=q.clock(),available_bytes=free))
            q.acquire(row,limits)
        s=q.Session(out,cfg["http"],request=checked)
        s.seq=COUNT
        s.counts=Counter(row["source"]for row in rows)
        for args in suffix:
            s.get(*args)
        q.commit(journal,dict(event="fin",after=s.seq,utc=q.clock(),available_bytes=capacity()))
    complete=(dest/"observations.jsonl").read_bytes()
    c.require(complete.startswith(raw) and len(complete.splitlines())==528,"journal non raccordé")
    with (dest/"recu.json").open("x")as out:
        q.commit(out,dict(protocol=q.SHA,selection=SELECTION,records=c.sha(complete),
                          attempts=dict(s.counts),stopped=sorted(s.stopped),n=480,
                          end_utc=q.clock(),scripts={name:c.sha((c.BASE/name).read_bytes())
                                                     for name in ("commun.py","collecter.py")}))
    print("Terminé",dict(s.counts),flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",type=Path)
    parser.add_argument("destination",type=Path)
    os.umask(0o077)
    args=parser.parse_args()
    resume(args.source,args.destination)
