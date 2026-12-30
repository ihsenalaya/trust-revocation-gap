"""Independent private replay for direct88 P1/P4. Accept only the two retrieved byte dictionaries."""
import base64
import csv
import gzip
import hashlib
import json
import re
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

S = 10**9
G = 750000000
U = 5000000
FILES = ("opening.json","raw.json.gz","result.json")
ROOT = Path(__file__).resolve().parent
DIGEST = "sha256:8c07cbfaf0baa3598dd780f788ce88caf74cc26e4d8cf9c0ab73a2fbc337c620"
CONFIG = "sha256:324712fb61971664d40e7e2d97626d920d02cbc6516f27e753aea4b8dc5023da"
BINARY = "2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7"
CRICTL = "e26e780401ee717e3f9d68b213539691f7852e18c1d896a2db60dd6e02c05911"


def require(v,msg):
    if not v:
        raise ValueError(msg)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(rows):
    obj=dict(rows)
    require(len(obj)==len(rows),"duplicate-key")
    return obj


def read(raw):
    return json.loads(raw,object_pairs_hook=unique)


def unpack(a,b,unit,attempt):
    require(all(type(a[k]) is bytes and a[k] and type(b[k]) is bytes and a[k]==b[k] for k in FILES),"backup")
    opening=read(a[FILES[0]])
    d=read(gzip.decompress(a[FILES[1]]))
    result=read(a[FILES[2]])
    plan=d["plan"]
    require(result["raw_sha256"]==sha(a[FILES[1]]) and re.fullmatch("[0-9a-f]{64}",opening["instance"]),"receipt")
    require(result["unit"]==unit==plan["unit"] and result["attempt"]==attempt==plan["attempt"]
        and re.fullmatch("[a-z][a-z0-9-]{1,30}[a-z0-9]",attempt),"identity")
    require(plan["coverage_sha"]=="76c01618f5ec49505b9accba4ce3d8e60745bc19","origin")
    require(set(plan["scripts"])=={"observer.py","collect.py","render.py","workload.py","replay.py","emit.py","dual.py"}
            and all(re.fullmatch("[a-f0-9]{64}",v) for v in plan["scripts"].values()),"code")
    return opening,d,result


def receipt(a,b,unit,attempt):
    """Private clearance for bounded teardown. No scientific verdict."""
    o,d,r=unpack(a,b,unit,attempt)
    return dict(unit=unit,attempt=attempt,instance=o["instance"],uids=d.get("uids"),source=d.get("source_uid"),
                files={k:sha(a[k]) for k in FILES},opening=o["input"],two_equal=True)


def clock(points):
    require(len(points)>=481 and all(a<=b for a,t,b in points),"clock")
    for x,y in zip(points[:480],points[1:481]):
        require(200000000<=y[0]-x[0]<=300000000,"clock-cadence")
    span=max(t-a for a,t,b in points)-min(t-b for a,t,b in points)
    require(span<=U and points[480][2]-points[0][0]>=120*S,"drift")
    return span


def source(d):
    decode=lambda s:base64.b64decode(s,validate=True)
    records=d["signed"]
    key=records[0][2]["signing_key_b64"]
    pk=Ed25519PublicKey.from_public_bytes(decode(key))
    h={}
    previous=0
    for start,end,entry in records:
        raw=decode(entry["payload_b64"])
        pk.verify(decode(entry["signature_b64"]),raw)
        msg=read(raw)
        digest=sha(raw)
        require(entry["signing_key_b64"]==key and entry["payload_sha256"]==digest
                and msg==entry["statement"] and previous<msg["version"]==start[1]<=end[1]
                and msg["subject"]==d["plan"]["registry"]+"/trg/p5@"+DIGEST,"signed-payload")
        previous=msg["version"]
        h[digest]=msg["status"]
    require(len(records)==len(h)>=2 and list(h.values())==["trusted"]*(len(records)-1)+["revoked"],"source-order")
    require(records[-1][0][0]>=d["t0"][0] and records[-1][1][2]<=d["commit"][2],"origin")
    accesses=[h[val] for a,b,val in d["access"]]
    require("trusted" in accesses and accesses[-1]=="revoked","proof-not-read")
    decisions=[read(txt) for _,txt in d["operator"] if txt.strip().startswith("{")]
    require(any(e["state"]=="TRUSTED" for e in decisions),"no-predecision")
    rev=[e for e in decisions if e["state"]=="REVOKED"]
    require(rev and all(e["event"]=="trg31_decision" and e["backend"]=="B"
        and [e["workloadUID"],e["assessmentUID"]]==d["uids"]
        and e["image"]==msg["subject"] and e["mono_before_ns"]<=e["mono_after_ns"] for e in decisions),"decision")
    return rev[0]["utc_ns"]


def check_pin(v, kind):
    require(type(v) is str and v.split("@")[-1].split("://")[-1] in (DIGEST,CONFIG),kind)


def active(items):
    return {(r["uid"],r["cid"]) for r in items if r["running"]}


def history(rows,offset,start):
    first=None
    last=None
    absent=False
    returned=False
    gaps=0
    previous=None
    event=None
    ids=set()
    for a,b,items,err in rows:
        if a[1]<start+offset:
            continue
        require(a[0]<=a[2]<=b[0]<=b[2] and (previous is None or previous[1][2]<=a[0]),"stream-order")
        if previous is not None and (a[0]-previous[0][0]>G or b[2]-previous[1][2]>G):
            gaps+=1
            first=last=None
        previous=a,b
        if not err:
            ids.update(active(items))
        if err or b[2]-a[0]>G:
            gaps+=1
            first=last=None
        elif active(items):
            returned=returned or absent
            first=last=None
        else:
            absent=True
            if first is None:
                first=b[2]
            if last is None and a[0]>=first+S:
                last=b[1]+offset
                if event is None:
                    event=(a[1]-offset,b[1]+offset)
    require(previous is not None,"missing-stream")
    return dict(ids=ids,gaps=gaps,first=event,last=last,read=previous[0][1]-offset,returned=returned)


def verify(a,b,unit,attempt):
    o,d,r=unpack(a,b,unit,attempt)
    require(r["status"] in ("ok","failed","censored"),"invalid-attempt")
    with (ROOT.parent/"couverture.csv").open(newline="",encoding="utf-8-sig") as f:
        ref,=[row for row in csv.DictReader(f) if row["id_source"]==unit and row["serie"] in ("p1","p4")]
    require(d["binary"]==BINARY and len(set(d["plan"]["nodes"]))==len(d["nodes"])==2,"version")
    t0=d["t0"][1]
    end=d["commit"][1]
    when=source(d)
    require(t0<=end<=when,"reversed-source")
    controls=[v for v in d["api"] if t0-5*S-S//4<=v["a"][1]<t0]
    before=active(controls[-1]["items"])
    require(len(before)==2 and len({u for u,c in before})==2 and len({c for u,c in before})==2 and
            len({v["rs"] for v in controls[-1]["items"]})==1 and controls[-1]["b"][1]-controls[0]["a"][1]>=5*S-S//4,
            "replicas")
    require(all(r0["status"]=="TRUSTED" and r0["desired"]==2 and active(r0["items"])==before
            and all(v["ready"] and not v["deleting"] and v["restarts"]==0 for v in r0["items"]) for r0 in controls),
            "initial-control")
    require(all(y["a"][0]-x["a"][0]<=G for x,y in zip(controls,controls[1:])),"control-hole")
    long=unit.startswith("p1-long-")
    nodes=d["plan"]["nodes"]
    expected=set(nodes) if long else {nodes[(int(ref["bloc"])-1)%2]}
    require({v["node"] for v in controls[-1]["items"]}==expected,"placement")
    revoked=[v for v in d["api"] if v["status"]=="REVOKED" and v["a"][1]>=t0]
    require(revoked and d["api"][-1]["desired"]==0 and d["api"][-1]["scale"]=="true","not-evicted")
    for snap in d["api"]:
        for pod in snap["items"]:
            if pod["running"]:
                check_pin(pod["image"],"api-image")
    api=history(((r0["a"],r0["b"],r0["items"],None) for r0 in d["api"]),0,t0)
    streams={"api":api}
    spans=[clock(d["controller_clock"])]
    require(len({n["ready"]["boot"] for n in d["nodes"].values()})==2,"boot")
    for j,node in enumerate(nodes):
        n=d["nodes"][node]
        require(n["ready"]["binary_sha256"]==CRICTL and n["ready"]["own_witness"]["points"][-1][1]["state"] in ("Z","X"),"sensor")
        for stage in ("before","after"):
            rows=n[stage]["offset"]
            low=max(b0[1]-c0[1] for a0,b0,c0 in rows)
            high=min(b0[1]-a0[1] for a0,b0,c0 in rows)
            require(len(rows)==12 and -U<=low<=high<=U,"offset")
        f=n["frames"]
        require([v["seq"] for v in f]==list(range(n["after"]["count"])),"frame-gap")
        spans.append(clock(n["before"]["clock"]+[p for row in f for p in (row["cri"][0],row["linux"][1])]))
        identities={}
        seen_cri={}
        for sample in f:
            if sample["cri"][3] is None:
                for c in sample["cri"][2]:
                    check_pin(c["image"],"cri-image")
                    require(seen_cri.setdefault(c["cid"],(c["uid"],c["pod"]))==(c["uid"],c["pod"]),"cri-reuse")
            if sample["linux"][3] is not None:
                continue
            for row in sample["linux"][2]:
                uid,cid=row["uid"],row["cid"]
                check_pin(row["image"],"list-image")
                check_pin(row.get("inspected_image"),"inspect-image")
                require(seen_cri.get(cid)==(uid,row["pod"]),"orphan-linux")
                key=(uid,row["inode"],tuple(row["init"]))
                require(row["inode"]>0 and cid in row["cgroup"].split("/")[-1] and "pod"+uid in row["cgroup"].replace("_","-")
                        and identities.setdefault(cid,key)==key and row["running"]==bool(row["processes"]),"pid-reuse")
        for kind in ("cri","linux"):
            rows=[v[kind] for v in f]
            selected=[v for v in rows if t0-5*S<=v[0][1]<t0-U]
            want=active(v for v in controls[-1]["items"] if v["node"]==node)
            require(len(selected)>1 and selected[-1][1][1]-selected[0][0][1]>=5*S-2*G
                    and all(not row[3] and active(row[2])==want for row in selected)
                    and all(y[0][0]-x[0][0]<=G for x,y in zip(selected,selected[1:])),"node-control")
            streams[kind+str(j)]=history(rows,U,t0)
    all_seen=set().union(*(s["ids"] for s in streams.values()))
    replacements=all_seen-before
    unbound=replacements-streams["linux0"]["ids"]-streams["linux1"]["ids"]
    gaps=sum(s["gaps"] for s in streams.values())
    failed=bool(replacements or any(s["returned"] for s in streams.values()) or revoked[0]["action"]!="evict")
    strict=False
    if all(s["last"] for s in streams.values()):
        horizon=(60 if long else 1)*S
        due=max(s["last"] for s in streams.values())+horizon+10*S
        cap=max(s["first"][1] for s in streams.values())+horizon+30*S
        strict=all(due<=s["read"]<=cap for s in streams.values()) and not unbound and gaps==0
    state="failed" if failed else ("ok" if strict else "censored")
    require(state==r["status"] and strict==r["strict"] and len(replacements)==r["replacements"]
            and gaps==r["gaps"] and len(unbound)==r["unbound"] and sorted(spans)==sorted(r["clock_range_ns"]),"discordance")
    for kind in ("api","cri","linux"):
        events=[v["first"] for k,v in streams.items() if k.startswith(kind)]
        values=[max(pair[i] for pair in events)-origin for i,origin in enumerate((end,t0))] if all(events) else None
        require(values==r[kind+"_confirm_ns"],"time-discordance")
    return dict(unit=unit,source_version=ref["version_kind"],status=state,strict=strict,gaps=gaps,
                replacements=len(replacements),unbound=len(unbound),api_confirm_ns=r["api_confirm_ns"],
                cri_confirm_ns=r["cri_confirm_ns"],linux_confirm_ns=r["linux_confirm_ns"],
                decision_ns=[when-end,when-t0],raw_sha256=sha(a[FILES[1]]),result_sha256=sha(a[FILES[2]]))

