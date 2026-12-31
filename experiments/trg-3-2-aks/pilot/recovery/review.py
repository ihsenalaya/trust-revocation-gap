"""Verify the separate loopback control, keeping private identifiers out of results."""
import argparse,base64,json,re,sys,zlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import render as R
from render import need,encoded,C

SHA=C.sha
EPS=5_000_000
SLACK=50_000_000
TIMEOUT=180_000_000
STEP=250_000_000
UID=r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
def unique(pairs):
    a=dict(pairs)
    need(len(a)==len(pairs),"duplicate")
    return a
def read(data):
    return json.loads(data,object_pairs_hook=unique,parse_constant=lambda _:need(False,"constant"))
def uint(n):return type(n) is int and n>=0
def payload(body):
    d=zlib.decompressobj()
    raw=d.decompress(base64.b64decode(body,validate=True),524288)
    need(d.eof and not d.unused_data and not d.unconsumed_tail,"payload")
    return read(raw)
def collect(f,name):
    fresh=name.startswith("new")
    wanted=[int(name[3:])] if fresh else list(range(104))
    seqs=[a[0] for a in f["order"]]
    need(seqs==wanted and type(f["session_sha256"]) is str and
         re.fullmatch("[a-f0-9]{64}",f["session_sha256"]),"session")
    received={};echo={};ends=[];last=-1
    for kind,n,t in f["events"]:
        need(uint(t) and t>=last,"chronology")
        last=t
        if kind=="socket_end":
            need(not ends and n in ("timeout","reset"),"socket_end")
            ends.append((n,t))
        else:
            need(not ends and n in wanted and kind in ("received","responded"),"event")
            if kind=="received":
                need(n not in received and (not received or n>max(received)),"server_sequence")
                received[n]=t
            else:
                need(n in received and n not in echo,"echo")
                echo[n]=t
    answers=dict(f["answers"])
    need(len(answers)==len(f["answers"]) and all(n in echo and uint(t) and received[n]<=t for n,t in f["answers"]),"reply")
    order={}
    dead=False
    for i,lag,status,t,sent in f["order"]:
        need(uint(lag) and lag<=SLACK,"cadence")
        if name=="silent" and 20<=i<64:
            need(status=="silent" and t is None and sent is None and i not in received,"silence")
            continue
        need(status in ("ok","late","timeout","closed","unavailable","reset","prohibited","refused"),"outcome")
        need((status=="closed")==dead,"reconnected")
        if dead:
            need(t is None and sent is None and i not in received,"closed_slot")
        else:
            need(uint(t) and t<=TIMEOUT+SLACK and isinstance(sent,bool),"duration")
            if i in received:need(sent and i*STEP+lag<=received[i],"unsent")
            if status in ("ok","late"):
                need(sent and i in answers and answers[i]<=i*STEP+lag+t,"ack")
                need((status=="ok")==((answers[i]-i*STEP-lag)<=TIMEOUT),"deadline")
            if status not in ("ok","late") and not (status=="timeout" and sent):
                dead=True
        order[i]=status
    need(len(ends)==(0 if fresh else 1),"end_count")
    need(set(received)<=set(order) and set(answers)<=set(order),"unexpected_delivery")
    if name=="loss":
        cut=f["forced"]
        need(len(cut)==2 and all(uint(t) for t in cut) and
             84*STEP-80_000_000<=cut[0]<=cut[1]<84*STEP,"forced_close")
    else:need(not f["forced"],"unexpected_cut")
    return dict(order=order,received=received,end=ends[0] if ends else None,echo=echo,
                late=sum(order[i]!="ok" for i in answers))

def assess(data):
    need(data["schema"]=="loopback-idle/1" and uint(data["origin"]),"protocol")
    clocks=data["clocks"]
    need(len(clocks)==106 and all(all(uint(c[x]) for x in ("lo","hi","utc")) and
         c["lo"]<=c["hi"] for c in clocks),"clock")
    need(all(a["hi"]<=b["lo"] for a,b in zip(clocks,clocks[1:])) and
         all(0<=c["lo"]-data["origin"]-i*STEP<=SLACK for i,c in enumerate(clocks[1:-1])),"sampling")
    span=max(c["utc"]-c["lo"] for c in clocks)-min(c["utc"]-c["hi"] for c in clocks)
    need(span<=EPS,"drift")
    allflows=data["flows"]
    names={"silent","loss","witness","new70","new90"}
    need(set(allflows)==names and len({f["session_sha256"] for f in allflows.values()})==5,"flows")
    q={name:collect(f,name) for name,f in allflows.items()}
    silent=q["silent"];loss=q["loss"]
    def good(name,a,b):return sum(q[name]["order"][i]=="ok" for i in range(a,b))
    before=good("silent",0,20);after=good("silent",64,104)
    witness=good("witness",0,104)
    fresh=good("new70",70,71)+good("new90",90,91)
    reason,end=silent["end"]
    forced=loss["end"][0]=="reset" and loss["end"][1]>=allflows["loss"]["forced"][0] and \
           good("loss",0,84)==84 and loss["order"][84]=="reset" and \
           all(loss["order"][i]=="closed" for i in range(85,104)) and max(loss["received"])<84
    need(before==20 and 19 in silent["echo"],"baseline")
    age=end-silent["echo"][19] if reason=="timeout" and max(silent["echo"])==19 else None
    if age is not None:need(age>=4_000_000_000 and end<64*STEP,"idle_timeout")
    return dict(initial_ok=before,initial_n=20,deliberate_idle_slots=44,after_ok=after,after_n=40,
                after_received=sum(i>=64 for i in silent["received"]),
                after_closed=sum(x=="closed" for x in silent["order"].values()),
                after_first_outcome=silent["order"][64],late_ack=silent["late"],
                idle_timeout_from_last_response_ns=age,server_end_ns=end,server_end=reason,
                witness_ok=witness,witness_n=104,new_ok=fresh,new_n=2,detected_shutdown=forced,
                gap_offset_ns=span,session_resumed="PASS" if after==40 else "FAIL",
                controls="PASS" if witness==104 and fresh==2 and forced else "FAIL")

def inspect(case,blob,digest):
    cfg=read(case)
    mc=cfg["metadata"]; sc=cfg["spec"]; lab=mc["labels"]
    cell=lab["trg32.io/cell"]
    exp=sc["containers"][0]
    host=sc["nodeSelector"]["kubernetes.io/hostname"]
    nodes=["aks-not-chosen", "aks-not-chosen"]
    nodes[int(cell[-1])]=host
    need(case==encoded(R.pod(lab["trg32.io/recovery"],exp["image"].split("/")[0],digest,nodes,cell)),"case")
    d=read(blob); pod=d["pod"]; spec=pod["spec"]; md=pod["metadata"]
    need(d["case_sha256"]==SHA(case) and md["name"]==mc["name"] and md["namespace"]==R.NS and
         not md.get("ownerReferences") and not md.get("deletionTimestamp") and
         all(md["labels"][k]==v for k,v in lab.items()),"identity")
    need(all(re.fullmatch(UID,x) for x in [d["cluster_uid"],d["node_uid"],d["boot"],d["namespace_uid"],md["uid"]])
         and md["resourceVersion"] and spec["nodeName"]==host,"scope")
    actual,=spec["containers"]
    need(all(actual[k]==exp[k] for k in ("name","image","command","securityContext","env"))
         and all(spec[k]==sc[k] for k in ("nodeSelector","serviceAccountName","automountServiceAccountToken",
                                      "enableServiceLinks","restartPolicy","activeDeadlineSeconds")) and
         all(spec["securityContext"][k]==v for k,v in sc["securityContext"].items()) and
         not any(spec.get(k) for k in ("volumes","initContainers","ephemeralContainers","hostNetwork","hostIPC","hostPID")) and
         not any(actual.get(k) for k in ("volumeMounts","envFrom","args","lifecycle","ports","readinessProbe","livenessProbe")),"sandbox")
    st,=pod["status"]["containerStatuses"]
    need(pod["status"]["phase"]=="Succeeded" and st["name"]=="loop" and st["restartCount"]==0 and
         st["imageID"].split("@")[-1]==exp["image"].split("@")[-1] and
         re.fullmatch("containerd://[a-f0-9]{64}",st["containerID"]) and st["state"]["terminated"]["exitCode"]==0,"runtime")
    data=payload(d["stdout"])
    probe=SHA(C.files()["probe.py"]) if cell.startswith("new") else C.PINS["probe.py"]
    need(data["run"]==mc["name"] and data["pod_sha256"]==SHA(md["uid"].encode()) and data["probe"]==probe,"instrument")
    agg=assess(data)
    private={k:d[k] for k in ("node_uid","namespace_uid","cluster_uid","boot","case_sha256")}
    private.update(copies=2,archive_sha256=SHA(blob),uid=md["uid"],cid=st["containerID"],name=md["name"],rv=md["resourceVersion"])
    return dict(control="loopback-idle/1",cell=cell,image=exp["image"].split("@")[-1],sha256=SHA(blob),**agg),private

def main():
    arg=argparse.ArgumentParser()
    for k in ("case","release"):arg.add_argument("--"+k,type=Path,required=True)
    for k in ("archive","left","right"):arg.add_argument("--"+k,type=Path)
    arg.add_argument("--copies",nargs=2)
    arg.add_argument("--digest",required=True)
    o=arg.parse_args()
    need(o.case.is_file() and not o.case.is_symlink(),"case")
    if o.archive:
        need(o.copies and not o.left and not o.right and o.archive.is_file() and not o.archive.is_symlink(),"inputs")
        raw=o.archive.read_bytes()
        need(o.copies[0].lower()==SHA(raw)==o.copies[1].lower(),"copies")
    else:
        need(not o.copies and o.left and o.right and not o.left.samefile(o.right) and
             all(f.is_file() and not f.is_symlink() for f in (o.left,o.right)),"inputs")
        raw=o.left.read_bytes()
        need(raw==o.right.read_bytes(),"copies")
    need(0<len(raw)<262144,"size")
    result,proof=inspect(o.case.read_bytes(),raw,o.digest)
    if o.release.exists():
        need(not o.release.is_symlink() and o.release.read_bytes()==encoded(proof),"release_exists")
    else:
        with o.release.open("xb") as h:h.write(encoded(proof))
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    try:main()
    except Exception as e:
        print("replay_refused "+(str(e) if type(e) is ValueError and re.fullmatch("[a-z_]{2,40}",str(e)) else type(e).__name__),file=sys.stderr)
        raise SystemExit(3)
