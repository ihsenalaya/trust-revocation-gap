"""Independent reduction of private p14/raw.json.gz. No connection to the API."""
import base64
import gzip
import hashlib
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from observer import SECOND as S, PERIOD, need
from workload import params, APP

GAP=750_000_000
U=5_000_000


def clock_series(points):
    need(len(points)>=481,"clock-short")
    need(all(a<=b for a,t,b in points) and all(200000000<=y[0]-x[0]<=300000000
         for x,y in zip(points[:480],points[1:481])) and points[480][2]-points[0][0]>=120*S,"clock-cadence")
    span=max(t-a for a,t,b in points)-min(t-b for a,t,b in points)
    need(span<=U,"clock-drift")
    return span


def clocks(data,final):
    need(len(data["nodes"])==2 and len({n["ready"]["boot"] for n in data["nodes"].values()})==2,"workers")
    spans=[clock_series(data["controller_clock"][:])]
    for n in data["nodes"].values():
        for phase in ["before","after"] if final else ["before"]:
            rows=n[phase]["offset"]
            low=max(b[1]-c[1] for a,b,c in rows)
            high=min(b[1]-a[1] for a,b,c in rows)
            need(len(rows)==12 and -U<=low<=high<=U,"offset")
        frames=n["frames"][:]
        if final:
            need(len(frames)==n["after"]["count"] and all(r["seq"]==i for i,r in enumerate(frames)),"missing-frame")
        spans.append(clock_series(n["before"]["clock"]+[p for row in frames for p in (row["cri"][0],row["linux"][1])]))
    return spans


def active(items):
    return {(r["uid"],r["cid"]) for r in items if r["running"]}


def valid_control(d):
    row=d["api"][-1]
    pods=row["items"]
    if len(pods)!=2 or row["desired"]!=2 or row["status"]!="TRUSTED" or not row["applied"]:
        return False
    if len({v["rs"] for v in pods})!=1 or len(active(pods))!=2:
        return False
    if not all(v["running"] and v["ready"] and not v["deleting"] and v["restarts"]==0 for v in pods):
        return False
    long,block,_=params(d["plan"]["unit"])
    nodes=d["plan"]["nodes"]
    expected=set(nodes) if long else {nodes[(block-1)%2]}
    if {v["node"] for v in pods}!=expected:
        return False
    for node,n in d["nodes"].items():
        if not n["frames"]:return False
        for key in ("cri","linux"):
            a,b,items,error=n["frames"][-1][key]
            if error or abs(row["b"][1]-b[1])>GAP or active(items)!=active(v for v in pods if v["node"]==node):
                return False
            if key=="linux" and any(v["running"] and not any(p["role"]=="pid1" for p in v["processes"]) for v in items):
                return False
    return True


def streams(d):
    start=d["t0"][1]
    yield "api",[(r["a"],r["b"],r["items"],None) for r in d["api"] if r["a"][1]>=start]
    for i,node in enumerate(d["plan"]["nodes"]):
        for kind in ("cri","linux"):
            yield kind+str(i),[r[kind] for r in d["nodes"][node]["frames"][:] if r[kind][0][1]>=start+U]


def windows(rows,margin):
    previous=first=confirmation=None
    stable=[]
    holes=0
    returned=False
    seen_empty=False
    for a,b,items,error in rows:
        if previous is not None:
            need(previous[1][2]<=a[0],"overlap")
            if a[0]-previous[0][0]>GAP or b[2]-previous[1][2]>GAP:
                holes+=1
                first=confirmation=None
        previous=(a,b)
        if error or b[2]-a[0]>GAP:
            first=confirmation=None
            holes+=1
        elif active(items):
            returned|=seen_empty
            first=confirmation=None
        else:
            seen_empty=True
            first=first or (a,b)
            if confirmation is None and a[0]-first[1][2]>=S:
                confirmation=b[1]+margin
                stable.append([first[0][1]-margin,first[1][1]+margin,a[1]-margin,confirmation])
    return dict(stable=stable,last=confirmation,holes=holes,returned=returned,
                read=previous[0][1]-margin if previous else None)


def follow(d):
    long,_,_=params(d["plan"]["unit"])
    views={k:windows(rows,U if k!="api" else 0) for k,rows in streams(d)}
    elapsed=d["api"][-1]["b"][1]-d["t0"][1]
    if not all(v["stable"] for v in views.values()):
        return dict(done=elapsed>=90*S,covered=False,views=views)
    ref=max(v["stable"][0][3] for v in views.values())
    horizon=(60 if long else 1)*S
    cap=ref+horizon+30*S
    threshold=max(v["last"] or 0 for v in views.values())+horizon+10*S
    covered=all(v["last"] and threshold<=v["read"]<=cap for v in views.values())
    return dict(done=covered or d["api"][-1]["b"][1]>=cap,covered=covered,views=views,ref=ref,threshold=threshold)


def signatures(d):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    decode=lambda s:base64.b64decode(s,validate=True)
    records=d["signed"]
    key=records[0][2]["signing_key_b64"]
    pk=Ed25519PublicKey.from_public_bytes(decode(key))
    last=0
    for i,(a,b,record) in enumerate(records):
        raw=decode(record["payload_b64"])
        pk.verify(decode(record["signature_b64"]),raw)
        s=record["statement"]
        need(json.loads(raw)==s and hashlib.sha256(raw).hexdigest()==record["payload_sha256"]
             and record["signing_key_b64"]==key and s["version"]==a[1] and last<a[1]<=b[1]
             and s["subject"]==d["plan"]["registry"]+APP
             and s["status"]==("revoked" if i==len(records)-1 else "trusted"),"source")
        last=s["version"]
    need(len(records)>=2 and records[-1][0][0]>=d["t0"][0] and records[-1][1][2]<=d["commit"][2]
         and any(h==records[-1][2]["payload_sha256"] for a,b,h in d["access"]),"unread")


def evaluate(d):
    spans=clocks(d,True)
    signatures(d)
    need(valid_control(dict(d,api=[r for r in d["api"] if r["b"][1]<d["t0"][1]],
        nodes={k:dict(n,frames=[f for f in n["frames"] if f["linux"][1][1]<d["t0"][1]]) for k,n in d["nodes"].items()})),"baseline")
    a=[r for r in d["api"] if d["t0"][1]-5*S-PERIOD<=r["a"][1]<d["t0"][1]]
    need(a and a[-1]["b"][1]-a[0]["a"][1]>=5*S-PERIOD and
         all(r["status"]=="TRUSTED" and r["desired"]==2 and active(r["items"])==active(a[0]["items"]) for r in a)
         and all(y["a"][0]-x["a"][0]<=GAP for x,y in zip(a,a[1:])),"control")
    initial=active(a[0]["items"])
    for node,n in d["nodes"].items():
        expected=active(v for v in a[0]["items"] if v["node"]==node)
        for k in ("cri","linux"):
            selected=[r[k] for r in n["frames"] if d["t0"][1]-5*S<=r[k][0][1]<d["t0"][1]-U]
            need(len(selected)>1 and selected[-1][1][1]-selected[0][0][1]>=5*S-2*GAP and
                all(not err and active(items)==expected for _,_,items,err in selected) and
                all(y[0][0]-x[0][0]<=GAP for x,y in zip(selected,selected[1:])),"node-control")
    f=follow(d)
    need(f["done"],"short-end")
    issued=d["t0"][1]
    committed=d["commit"][1]
    revoked=[r for r in d["api"] if r["status"]=="REVOKED" and r["a"][1]>=issued]
    need(revoked and d["api"][-1]["desired"]==0 and d["api"][-1]["scale"]=="true","no-eviction")
    state=f["views"]
    extra=set()
    bound=set()
    for k,rows in streams(d):
        for left,right,items,error in rows:
            if not error:
                extra.update(active(items)-initial)
                if k.startswith("linux"):
                    bound.update(active(items))
    def delay(keys):
        if not all(state[k]["stable"] for k in keys):
            return None
        return [max(state[k]["stable"][0][i] for k in keys)-t for i,t in [(2,committed),(3,issued)]]
    failed=bool(extra or any(v["returned"] for v in state.values()) or revoked[0]["action"]!="evict")
    ok=f["covered"] and all(not v["holes"] for v in state.values()) and not extra-bound
    return dict(unit=d["plan"]["unit"],attempt=d["plan"]["attempt"],status="failed" if failed else
                "ok" if ok else "censored",api_confirm_ns=delay(["api"]),cri_confirm_ns=delay(["cri0","cri1"]),
                linux_confirm_ns=delay(["linux0","linux1"]),strict=bool(ok),replacements=len(extra),
                unbound=len(extra-bound),clock_range_ns=spans,gaps=sum(v["holes"] for v in state.values()))


if __name__=="__main__":
    raw=Path(sys.argv[1]).read_bytes()
    need(hashlib.sha256(raw).hexdigest()==sys.argv[2],"sha")
    if Path("/p5").exists():sys.path.insert(0,"/p5")
    print(json.dumps(evaluate(json.loads(gzip.decompress(raw))),sort_keys=True))

