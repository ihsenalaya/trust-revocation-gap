"""Instrumental retry. The network contract and measurements remain those of replay.py."""
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import types

HERE=Path(__file__).resolve().parent
INCIDENT="fc4daaaf4a2f567dace726bc3e705caca2ba770097c08dc37df1ac636380d342"
ANCHOR="4ece59b310f9e6fe50d051afb24c6cdbfda9ebdc26ad3f262796209dfe43b1b0"
RUN="trg32-p2-02"
FIRST="trg32-p2-01"
TOPOLOGY={"topology.kubernetes.io/region","topology.kubernetes.io/zone"}
source=HERE/"replay.py"
body=source.read_bytes()
if hashlib.sha256(body).hexdigest()!=ANCHOR:raise ValueError("reader drift")
r=types.ModuleType("p2_initial")
r.__file__=str(source)
exec(compile(body,str(source),"exec"),r.__dict__)
read=r.read
need=r.need
original=r.identities

def recover(raw):
    need(r.sha(raw)==INCIDENT,"incident-archive")
    contents={}
    folder=FIRST+"-recovery"
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tf:
        for member in tf:
            if member.isdir():continue
            bits=member.name.split("/")
            need(len(bits)==2 and bits[0]==folder and member.isfile() and bits[1] not in contents,"incident-member")
            contents[bits[1]]=tf.extractfile(member).read()
    need(set(contents)=={"render.json","status.json","target.json","witness.json","target.log","witness.log","SHA256SUMS"},
         "incident-coverage")
    r.manifest(contents,r.sha(contents["SHA256SUMS"]))
    status=r.parse(contents["status.json"])
    conf=r.parse(contents["render.json"])
    r.render_check(conf)
    need(conf["run"]==FIRST and status["schema"]=="trg.p2.recovery/1" and
         status["client"] is False and status["policy"] is False and status["stage"]=="incomplete" and
         status["render_sha256"]==r.sha(contents["render.json"]) and status["verdict"]=="INCONCLUSIVE","incident-scope")
    for role in ("target","witness"):
        obj=r.parse(contents[role+".json"])
        rows=r.lines(contents[role+".log"])
        need(obj["phase"]=="Succeeded" and obj["role"]==role and obj["name"]==FIRST+"-"+role and
             set(obj["labels"])==set(conf["pods"][role]["metadata"]["labels"])|TOPOLOGY and
             rows[0][0:4]==["start",FIRST,role,obj["uid"]] and rows[-1][0]=="end" and
             rows[-1][3] is False,"incident-identity")
    return dict(attempt=FIRST,verdict="INCONCLUSIVE",raw_sha256=INCIDENT,servers=2,client=False,policy=False,
                reason="admission_topology_labels",scientific_units=0)

def bound(files,cfg):
    extra=r.parse(files["placement.json"])
    status=r.parse(files["status.json"])
    labels=extra["labels"]
    need(cfg["run"]==RUN and extra["retry_of"]==FIRST and extra["incident_sha256"]==INCIDENT and
         "faults.jsonl" not in files,"retry-identity")
    need(extra["node"]==status["node"] and extra["boot"]==status["boot"] and set(labels)==TOPOLOGY and
         all(isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}",v) for v in labels.values()),
         "topology")
    # Keep every admission label for competing-selector evaluation. Only
    # the expected two extra labels from the pinned node may be present.
    admitted=copy.deepcopy(cfg)
    for obj in admitted["pods"].values():
        obj["metadata"]["labels"].update(labels)
    return original(files,admitted)

r.identities=bound

def check(files,trusted):
    out=r.check(files,trusted)
    out.update(retry_of=FIRST,incident_sha256=INCIDENT,admitted_topology_checked=True,
               previous_attempt="INCONCLUSIVE")
    return out

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("archive",type=Path)
    p.add_argument("--manifest-sha")
    p.add_argument("--incident-only",action="store_true")
    args=p.parse_args()
    try:
        if args.incident_only:result=recover(args.archive.read_bytes())
        else:result=check(read(args.archive),args.manifest_sha)
    except Exception as e:
        print(json.dumps(dict(verdict="INCONCLUSIVE",reason=str(e) if isinstance(e,r.Rejected) else type(e).__name__)))
        sys.exit(3)
    print(json.dumps(result,sort_keys=True,indent=2))
    sys.exit(0 if args.incident_only or result["verdict"]=="OBSERVED" else 1)
