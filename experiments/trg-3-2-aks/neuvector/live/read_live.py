"""Independent private receipt replay. Never writes raw records or accepts a missing copy."""
import argparse,base64,io,json,re,sys,tarfile,hashlib
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import http_review as R
import adapter as A
import http_plan as H
from plan import pack,decode,sha,require as check,S,EPS
sys.path.insert(0,str(HERE.parent/"install"))
import bridge
SIGNER="sha256:c0f77c1c2fa6b52ed3586416a0703cece0410daff6f954c8b223c328f575dc8b"
CONTROL="sha256:f157393fc81da4f3bf07a5afcc7802e56731f94518fe95a8c336c7a713d70b3b"
IMAGE="sha256:6844d32719f91c0446ec83a896aaed86f06a3b8cd61b263103b61641261ac2b8"
NVD={"enforcer":"sha256:5cbbdb95eb24cf6189bc767946e94e1615cd441bc4dfc031eafb72a4db5a50c0","controller":"sha256:75400c1b81358778790519d3ff84cbf104a15585fdb46f2bcab4d95e4b5d57cd"}
roles=("target","witness","client")

def archive(data,pin,run):
    check(re.fullmatch("nv32h-0[1-8]-[12]",run) and len(data)<=9*2**20 and pin==sha(data),"archive")
    files={}
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:") as tar:
        for i,m in enumerate(tar):
            check(i<650 and m.name.split("/")[0]==run and m.size<8*2**20,"tar")
            if m.isdir(): continue
            path=m.name[len(run)+1:]
            check(m.isfile() and (path=="SHA256SUMS" or re.fullmatch(r"[a-z0-9.-]+(?:/[a-z0-9.-]+)?",path)) and
                not any(p in (".","..") for p in path.split("/")) and path not in files,"member")
            files[path]=tar.extractfile(m).read()
    pins={}
    for line in files["SHA256SUMS"].decode("ascii").splitlines():
        h,path=line.split("  ./",1)
        check(path not in pins and sha(files[path])==h,"member_digest")
        pins[path]=h
    check(set(files)-{"SHA256SUMS","watchers"}==set(pins),"coverage")
    if "watchers" in files:check(re.fullmatch(rb"(?:[0-9]+\n)+",files["watchers"]),"pid_log")
    return files

def lines(data):
    check(data.endswith(b"\n"),"truncated")
    return [decode(x) for x in data.splitlines()]

def frames(files,role,run):
    rows=lines(files[role+".log"])
    ids=[decode(files[role+"."+stage+".json"]) for stage in ("start","id")]
    for item in ids:
        c=item["container"]
        check(item["uid"]==ids[0]["uid"] and item["ip"]==ids[0]["ip"] and item["node"]==ids[0]["node"] and
              c["containerID"]==ids[0]["container"]["containerID"] and c["restartCount"]==0 and
              c["imageID"].split("@")[-1]==IMAGE,"identity")
    check(all(r["run"]==run and r["index"]==n and r["role"]==("timer" if role.startswith("timer") else role)
              and r["uid"]==ids[0]["uid"] and r["event"] not in ("error","server_error") for n,r in enumerate(rows,1)),
          "log_continuity")
    check(rows[0]["event"]=="identity" and rows[0]["image"]==IMAGE and rows[0]["offsets_zero"] is True and
          rows[1]["event"]=="schedule" and rows[1]["start_ns"]==decode(files["start.json"]),"schedule")
    return rows

def clock_logs(files,run):
    start=decode(files["start.json"])
    clocks=[]
    exchanges=[]
    for i in range(2):
        rows=frames(files,"timer"+str(i),run)
        seq=[x for x in rows if x["event"]=="clock"]
        check([r["seq"] for r in seq]==list(range(806)) and rows[-1]["event"]=="stop","clock_slots")
        clocks.append(dict(boot=rows[0]["boot"],samples=[x["sample"] for x in seq]))
        for x in rows:
            if x["event"]=="exchange":
                check(i==0 and x["seq"]==len(exchanges),"sync")
                exchanges.append([x[k] for k in ("before","remote","after")])
    check(clocks[0]["boot"]!=clocks[1]["boot"],"clock_domains")
    R.old.check_sync(exchanges,start,[R.old.clock_proof(c,start) for c in clocks])
    return clocks,exchanges

def derive_http(files,doc,clocks):
    start=decode(files["start.json"])
    obs=lines(files["reader.log"])
    check(obs[0]["event"]=="pre" and len(obs)==162,"pod_reads")
    members={}
    beams=[]
    rx={}
    logs={}
    for role in roles:
        rows=frames(files,role,doc["run"])
        logs[role]=rows
        i=doc["position"][role+"_node"]
        m=decode(files[role+".start.json"])
        c=m["container"]
        check(m["node"]==doc["nodes"][i] and rows[0]["boot"]==clocks[i]["boot"] and m["phase"]=="Running"
              and m["token"] is False and c["ready"] and rows[1]["utc_ns"]<start and rows[-1]["utc_ns"]>=start+80*S,
              "pod_identity")
        members[role]=dict(name=m["name"],ip=m["ip"],uid=m["uid"],node=m["node"],namespace=m["namespace"],
              image=doc["leaf"],image_id=c["imageID"],container=c["containerID"].removeprefix("containerd://"),
              restart_count=0,ready_ns=rows[1]["utc_ns"],alive_until_ns=rows[-1]["utc_ns"])
        for x in rows:
            if x["event"]=="http":
                row=x["row"]
                check(row["flow"] in (("target","witness") if role=="client" else (role+"_health",)),"stream")
                for k in ("start","end"):
                    utc=row[k+"_utc_ns"]
                    row[k]=[utc-EPS,utc+EPS]
                beams.append(row)
            if x["event"]=="rx":
                check(x["request_id"] not in rx,"duplicate_delivery")
                rx[x["request_id"]]=(role,x["peer"])
    check(len(beams)==1280,"coverage_http")
    effects={x["event_id"] for x in beams}
    check(set(rx)<=effects,"foreign_probe")
    for x in beams:
        if x["status"]=="OK" or x["event_id"] in rx:
            check(rx.get(x["event_id"])==(x["flow"].split("_")[0],x["source_ip"]+":"+str(x["source_port"])),"delivery")
    R.old.runtime(obs[1:],members,start)
    return beams,members,logs,obs[1:]

def clock_config(files):
    doc=decode(files["render.json"])
    signer=doc["source"]["spec"]["containers"][0]["image"]
    check(signer.endswith('/trg/d32-grant@'+SIGNER) and
          decode(files['source.start.json'])["container"]["imageID"].split("@")[-1]==SIGNER,"signer")
    check(doc["controlImage"].endswith("/trg/nv32-control@"+CONTROL) and doc["leaf"].endswith("/trg/nv32-http@"+IMAGE),"image")
    choice,=[x for x in H.positions() if x["id"]==doc["run"]]
    check(choice==doc["position"] and doc["target"]=="target" and doc["ata"]=="assessment","assignment")
    cfg=decode(files["task-probe.json"])["config"]
    scope=decode(files["scope.json"])
    check(cfg["ClusterUID"]==scope["TRG32_CLUSTER_UID"] and cfg["Image"]==doc["leaf"] and
          cfg["JournalName"]==doc["run"] and cfg["JournalNamespace"]==doc["sys"] and
          cfg["JournalUID"]==scope["TRG32_JOURNAL_UID"] and scope["TRG32_NV_ENGINE"]==choice["arm"] and
          cfg["PublicKeyB64"]==scope["TRG32_PUBLIC_KEY_B64"] and cfg["SourceKeyB64"]==scope["TRG32_SOURCE_KEY_B64"],"keys")
    return doc,cfg

def controllers(files,cfg):
    events=[]
    for line in files["control.log"].splitlines():
        if line.startswith(b"{"):
            x=decode(line)
            if x.get("event") in ("trg31_decision","trg32_journal_commit"):events.append(x)
            else:check("generation" not in x,"unmatched_controller_row")
        else:check(b"trg31_decision" not in line and b"trg32_journal_commit" not in line,"broken_controller_log")
    check(events and len(events)%2==0,"journal_pairs")
    bank={x["digest"]:x for x in lines(files["proof.log"])}
    anchors={}
    for name in files:
        if name=="open.json" or re.fullmatch(r"(?:generation-[0-9]+|action-(?:probe|withdraw|restore))\.json",name):
            x=decode(files[name])
            check(x["Data"]["record"]==x["Anchor"] and x["UID"]==cfg["JournalUID"] and x["RV"]==x["Again"],"witness")
            anchors[x["Anchor"]]=x["AnchorRV"]
    for row in lines(files["reader.log"]):
        if "anchor" in row.get("stores",{}):
            x=row["stores"]["anchor"]
            anchors[x["value"]["record"]]=x["rv"]
    if "anchor-watch.jsonl" in files:
        for row in lines(files["anchor-watch.jsonl"]):
            anchors[row["record"]]=row["rv"]
    if "anchors.events.jsonl" in files:
        for entry in lines(files["anchors.events.jsonl"]):
            if entry["type"]=="BOOKMARK":continue
            row=entry["object"]
            check(entry["type"] in ("ADDED","MODIFIED") and row["metadata"]["name"]=="trg31-anchor" and row["metadata"]["namespace"]==cfg["Namespace"],"anchor_stream")
            anchors[row["data"]["record"]]=row["metadata"]["resourceVersion"]
    # Outside-window renewals are retained in the raw tar. The analysis cutoff is fixed before acquisition.
    cutoff=decode(files["start.json"])+80*S
    events=[x for i,x in enumerate(events) if events[i-i%2]["utc_ns"]<=cutoff]
    proofs=[]
    for x in events[1::2]:
        check(x["event"]=="trg32_journal_commit","commit_order")
        raw=x["data"]["record"]
        check(raw in anchors,"anchor_coverage")
        rec=decode(raw)
        check(rec["Digest"] in bank,"payload_coverage")
        body=bank[rec["Digest"]]
        proofs.append(dict(x["data"],journal_uid=x["uid"],journal_rv=x["rv"],anchor=raw,anchor_rv=anchors[raw],
            payload_b64=body["payload_b64"],source_signature=body["source_signature"]))
    return b"".join(pack(x)+b"\n" for x in events),proofs

def check_processes(files,start,engine):
    sources=[lines(files["cost%d.log"%i]) for i in (0,1)]
    check(all(len(x)==82 and x[0]["pre"] is True for x in sources),"process_count")
    scope={}
    rows=[]
    actor=decode(files["session.json"])["session_stat"]["start_ticks"] if "session.json" in files else None
    other=set()
    for i,pair in enumerate(zip(sources[0][1:],sources[1][1:])):
        check(all(x["seq"]==i and abs(x["utc_ns"]-start-i*S)<=100000000 and
                  x["utc_ns"]<=x["end_ns"]<=x["utc_ns"]+100000000 for x in pair),"process_schedule")
        procs=[]
        auxiliary=set()
        for x in pair:
            for t in x["processes"]:
                h=t["process_sha256"]
                # Count the actual receiver as adapter. The idle bootstrap and
                # independent NV sensor are also captured and checked separately.
                if t["unit"]=="adapter" and actor is not None and t["start_ticks"]!=actor:
                    auxiliary.add(h)
                    continue
                obj={"container_sha256":t["identity"],"kind":"adapter" if t["unit"]=="adapter" else "engine","unit":t["unit"]}
                check(i==0 or scope.get(h)==obj,"process_identity")
                if i==0:scope[h]=obj
                procs.append(dict(t,kind=obj["kind"]))
        if actor is not None and engine=="NeuVector":
            if i==0:other=auxiliary
            check(len(other)==2 and other==auxiliary and sum(p["unit"]=="adapter" for p in procs)==1,"auxiliary_membership")
        rows.append(dict(seq=i,utc_ns=max(o["utc_ns"] for o in pair),processes=procs))
    R.old.costs(rows,start,engine,scope)
    return rows,scope

def diagnostics(files,run,aks):
    status=decode(files["status.json"])
    out=dict(position=run,stage=status["stage"],capture_exit=status["exit"],qualified=False,counts_towards_pairs=False)
    if status["stage"]!="collected" or status["exit"]!=0 or not status["scope"]:return out
    doc,cfg=clock_config(files)
    start=decode(files["start.json"])
    choice=doc["position"]
    check(doc["run"]==run and doc["phase"]=="qualification","not_a_qualification")
    clocks,_=clock_logs(files,run)
    beams,members,logs,obs=derive_http(files,doc,clocks)
    out.update(clocks=True,flows=4,observation_count=len(obs))
    root=dict(cluster_uid=cfg["ClusterUID"],image=cfg["Image"],namespace_uid=cfg["NamespaceUID"],
              decision_key=cfg["PublicKeyB64"],source_key=cfg["SourceKeyB64"],backend="C")
    controller,proofs=controllers(files,cfg)
    first,events=R.decisions(controller,proofs,dict(config=cfg),root,choice,start)
    out["signed"]=True
    out["observation"]=R.http(R.reader(aks),beams,choice,start,members,events)
    check_processes(files,start,choice["arm"])
    out["cost_sensor"]=True
    return out

def receive(data,aks):
    left=base64.b64decode(data["left"],validate=True)
    right=base64.b64decode(data["right"],validate=True)
    check(left==right,"copies")
    return diagnostics(archive(left,data["sha256"],data["run"]),data["run"],aks)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks",type=Path,required=True)
    a=p.parse_args()
    try: print(json.dumps(receive(decode(sys.stdin.buffer.read()),a.aks),sort_keys=True))
    except Exception as e:
        reason=str(e) if isinstance(e,ValueError) and re.fullmatch("[a-zA-Z0-9_]{1,60}",str(e)) else type(e).__name__
        print(json.dumps(dict(qualified=False,reason=reason)));raise SystemExit(3)
