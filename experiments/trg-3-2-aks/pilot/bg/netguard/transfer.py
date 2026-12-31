"""Offline exchange for a read-only AKS Run Command snapshot. Never extract paths."""
import argparse
import base64
import io
import json
from pathlib import Path
import sys
import tarfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
import paths
from paths import g,p,audit


def pins():
    return dict(image=p.PIN,worker=g.warm.WIRE,client=g.warm.WARM,substitute=paths.WIRE)


def parse(data):
    return json.loads(data,object_pairs_hook=audit.objpairs)


def decode(payload):
    blob=base64.b64decode(b"".join(payload.split()),validate=True)
    p.need(0<len(blob)<=512*1024,"snapshot size")
    with tarfile.open(fileobj=io.BytesIO(blob),mode="r:gz") as t:
        entry,=t.getmembers()
        p.need(entry.name=="snapshot.json" and entry.isfile() and entry.size<=2*1024**2,"archive entry")
        return parse(t.extractfile(entry).read())


def convert(a,e):
    p.scope(a)
    p.need(e["run"]==a.run and e["registry"]==a.registry and e["stage"]==a.stage,"snapshot scope")
    d=e["snapshot"]
    p.need(d["clusterwide"]==[],"additional clusterwide policy")
    if a.stage=="before":
        g.check(a,d)
        p.need(not d["pods"] and not d["services"],"unexpected objects")
    if a.stage=="servers":
        p.bind(a,d["pods"])
        return d["pods"]
    if a.stage in ("after","paths-after"):
        previous=parse(a.before.read_bytes())
        d["before"]=previous
        if a.stage=="after":
            d.update(d.pop("logs"))
        else:
            d.update({k:previous[k] for k in ("api_destinations","webhook_sources")})
    elif a.stage=="paths":
        peers=parse(a.peers.read_bytes())
        p.need(set(peers)=={"api_destinations","webhook_sources"},"private IP lists only")
        d.update(peers)
    return d


if __name__=="__main__":
    if sys.argv[1:]==["pins"]:
        print(json.dumps(pins(),separators=(",",":")))
    else:
        ap=argparse.ArgumentParser()
        ap.add_argument("stage",choices=["before","servers","after","paths","paths-after"])
        ap.add_argument("--registry",required=True)
        ap.add_argument("--nodes",nargs=2,required=True)
        ap.add_argument("--run",required=True)
        ap.add_argument("--peers",type=Path)
        ap.add_argument("--before",type=Path)
        a=ap.parse_args()
        output=convert(a,decode(sys.stdin.buffer.read()))
        print(json.dumps(output,separators=(",",":")))
