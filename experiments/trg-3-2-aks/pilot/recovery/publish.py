"""Offline export of the four sealed local TCP controls. Never contact Kubernetes."""
from datetime import datetime
import argparse,csv,io,sys,re
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import review as V
from review import R,need,SHA,C

DIGEST="sha256:5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b"
RUNNER="db64eff329ce159fa77653524ca4a5263a41513f177a42cabd1094917c610a0f"
NAME="idle11.csv"
FIELDS=("cell node order image probe_sha256 sha256 initial_ok initial_n deliberate_idle_slots "
        "after_ok after_n after_received after_closed after_first_outcome late_ack "
        "idle_timeout_from_last_response_ns server_end_ns server_end witness_ok witness_n "
        "new_ok new_n detected_shutdown gap_offset_ns session_resumed controls").split()

def safe(p):
    need(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<262144,"input")
    return p.read_bytes()

def collect(root):
    need(root.is_dir() and not root.is_symlink() and SHA(C.source(R.HERE/"loop.sh"))==RUNNER,"runner")
    prior_end=None
    seen={};conditions=set();nodes={};rows=[]
    for slot,cell in enumerate(R.ORDER,1):
        d=root/cell
        need(d.is_dir() and not d.is_symlink() and SHA(safe(d/"loop.sh"))==RUNNER,"directory")
        case=safe(d/"case.json")
        raw=safe(d/"capture.private")
        a,r=V.inspect(case,raw,DIGEST)
        need(a["cell"]==cell and V.read(safe(d/"start.private"))["uid"]==r["uid"],"start")
        need(safe(d/"release.json")==R.encoded(r) and V.read(safe(d/"release.private"))=={"removed":True},"retirement")
        target=V.read(raw)
        obj=target["pod"]
        trial=obj["metadata"]["labels"]["trg32.io/recovery"]
        conditions.add((target["namespace_uid"],target["cluster_uid"],trial,
                        obj["spec"]["containers"][0]["image"].split("@")[0]))
        need(len(conditions)==1,"conditions")
        node=int(cell[-1])
        who=(r["node_uid"],r["boot"],obj["spec"]["nodeName"])
        need(nodes.setdefault(node,who)==who,"worker drift")
        for key in ("uid","cid","name","archive_sha256"):
            need(r[key] not in seen.setdefault(key,set()),"duplicate")
            seen[key].add(r[key])
        term=obj["status"]["containerStatuses"][0]["state"]["terminated"]
        dates=[datetime.strptime(term[k],"%Y-%m-%dT%H:%M:%SZ") for k in ("startedAt","finishedAt")]
        need(dates[0]<dates[1] and (prior_end is None or dates[0]>prior_end),"overlap")
        prior_end=dates[1]
        a.update(node=node,order=slot,probe_sha256=V.payload(target["stdout"])["probe"])
        need(a.pop("control")=="loopback-idle/1" and set(a)==set(FIELDS),"schema")
        rows.append(a)
    need(all(a!=b for a,b in zip(nodes[0],nodes[1])),"nodes")
    text=io.StringIO()
    writer=csv.DictWriter(text,fieldnames=FIELDS,lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return text.getvalue().encode()

def audit(data):
    reader=csv.DictReader(io.StringIO(data.decode("ascii")),strict=True)
    records=list(reader)
    need(reader.fieldnames==FIELDS and [q["cell"] for q in records]==list(R.ORDER),"complete")
    seen=set()
    for i,r in enumerate(records,1):
        need(set(r)==set(FIELDS) and r["order"]==str(i) and r["node"]==r["cell"][-1],"position")
        old=r["cell"].startswith("old")
        need(r["image"]==(R.OLD if old else DIGEST) and r["probe_sha256"]==(C.PINS["probe.py"] if old else SHA(C.files()["probe.py"])),"pin")
        need(re.fullmatch("[0-9a-f]{64}",r["sha256"]) and r["sha256"] not in seen,"identity")
        seen.add(r["sha256"])
        def count(k):
            need(re.fullmatch("0|[1-9][0-9]*",r[k]),"integer")
            return int(r[k])
        need([count(k) for k in ("initial_n","initial_ok","deliberate_idle_slots","after_n","witness_n","new_n")]==[20,20,44,40,104,2],"profile")
        need(count("after_ok")<=count("after_received")<=40-count("after_closed") and
             count("witness_ok")<=104 and count("new_ok")<=2 and count("late_ack")<=60 and
             count("gap_offset_ns")<=V.EPS and count("server_end_ns")>0,"population")
        need(r["server_end"] in ("timeout","reset") and r["after_first_outcome"] in
             ("ok","timeout","closed","unavailable","reset","prohibited","refused","late"),"reason")
        if r["idle_timeout_from_last_response_ns"]:
            need(r["server_end"]=="timeout" and 4*10**9<=count("idle_timeout_from_last_response_ns")<count("server_end_ns")<16*10**9
                 and count("after_received")==0,"idle")
        need(r["detected_shutdown"] in ("True","False"),"loss")
        ctrl=count("witness_ok")==104 and count("new_ok")==2 and r["detected_shutdown"]=="True"
        need(r["controls"]==("PASS" if ctrl else "FAIL") and r["session_resumed"]==("PASS" if count("after_ok")==40 else "FAIL"),"verdict")
    return records

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--private",type=Path)
    p.add_argument("--out",type=Path,required=True)
    mode=p.add_mutually_exclusive_group(required=True)
    for k in ("write","check"):mode.add_argument("--"+k,action="store_true")
    a=p.parse_args()
    need(a.private or a.check,"private_required")
    dst=a.out/NAME
    body=collect(a.private) if a.private else safe(dst)
    audit(body)
    files={dst:body,a.out/(NAME+".sha256"):(SHA(body)+"  "+NAME+"\n").encode()}
    if a.write:
        a.out.mkdir(mode=0o700,parents=True,exist_ok=True)
        for k,b in files.items():
            if k.exists():need(safe(k)==b,"output drift")
        for k,b in files.items():
            if not k.exists():
                with k.open("xb") as h:h.write(b)
    for k,b in files.items():need(safe(k)==b,"output")
    print(SHA(body),NAME)

if __name__=="__main__":
    try:main()
    except Exception as e:
        print("projection_refused "+(str(e) if type(e) is ValueError and re.fullmatch("[a-z_ ]{2,40}",str(e)) else type(e).__name__),file=sys.stderr)
        raise SystemExit(3)
