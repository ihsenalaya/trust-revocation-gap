"""Independent, offline replay. Prints no addresses, UID, keys, or signed payloads."""
import argparse
import base64
import datetime as dt
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
sys.path.insert(0,str(Path(__file__).resolve().parent))
import render

LIMIT=130_000_000
SLACK=5_000_000
ROLES=("journal","client","target")
def need(ok,key):
    if not ok: raise ValueError(key)
def sha(b):return hashlib.sha256(b).hexdigest()
def raw(d):return json.dumps(d,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()
def h(d):return sha(raw(d))
def unique(pairs):
    d=dict(pairs)
    need(len(d)==len(pairs),"duplicate")
    return d
def load(b):return json.loads(b,object_pairs_hook=unique)
def b64(s,size):
    b=base64.b64decode(s,validate=True)
    need(len(b)==size and base64.b64encode(b).decode()==s,"base64")
    return b
def sig(key,kind,d,proof):
    Ed25519PublicKey.from_public_bytes(b64(key,32)).verify(b64(proof,64),("livegen/1/"+kind+"\n").encode()+raw(d))
def utc(s):
    m=re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z",s)
    need(m,"utc_format")
    return int(dt.datetime.fromisoformat(m[1]+"+00:00").timestamp())*10**9+int((m[2] or "").ljust(9,"0"))
def equal(a,b,why):need(raw(a)==raw(b),why)
def finite(t):return type(t) is int and t>0
def clock(x):
    need(list(x)==["Lo","UTC","Hi"] and all(map(finite,x.values())) and 0<=x["Hi"]-x["Lo"]<=SLACK,"clock")
    return x
def chain(*stamps):
    for a,b in zip(stamps,stamps[1:]):
        need(clock(a)["Hi"]<=clock(b)["Lo"],"causal_order")
def scope(r):
    return dict(ClusterUID=r["Cluster"],NamespaceUID=r["NS"],Namespace=r["Namespace"],
            Workload=r["Run"]+"-target",Image=r["Image"],Backend="C",JournalNamespace=r["JournalNamespace"],
            JournalName=r["Run"]+"-journal",JournalUID=r["Journal"]["UID"],PublicKeyB64=r["Journal"]["Key"],SourceKeyB64=r["Source"])
def record(r,x,i):
    proof=x["Source"]
    state=["TRUSTED","REVOKED","TRUSTED"][i-1]
    equal(proof,dict(Identity=h(r),Generation=i,State=state,At=proof["At"]),"source")
    sig(r["Source"],"source",proof,x["Proof"])
    data=x["Decision"]
    need(list(data)==["record","signature"],"sealed_map")
    b=data["record"].encode()
    sh=sha(b"TRG32/scope/v1\n"+raw(scope(r)))
    Ed25519PublicKey.from_public_bytes(b64(r["Journal"]["Key"],32)).verify(
        b64(data["signature"],64),b"TRG32/decision/v1\n"+sh.encode()+b"\n"+b)
    d=load(b)
    bind=dict(Backend="C",AssessmentUID=r["Journal"]["UID"],WorkloadUID=r["Target"]["UID"],
              Image=r["Image"],SpecHash=h(r))
    equal(d,dict(Binding=bind,Generation=i,Version=proof["At"],Issued=d["Issued"],Decided=d["Decided"],Expires=d["Expires"],
                 Digest=h(proof),KeyPin=h(r["Source"]),State=state,Action="quarantine" if i==2 else ""),"record")
    need(raw(d)==b and finite(d["Version"]),"record_encoding")
    at=clock(x["At"])
    issued=utc(d["Issued"]);expires=utc(d["Expires"])
    need(proof["At"]==issued<=utc(d["Decided"])<=at["UTC"]<expires-SLACK and expires-issued==12*10**9,"lease")
    return expires
def check_history(r,logs):
    y=logs["journal"]
    published=[y[i]["data"] for i in (2,5,8)]
    lease=[]
    for i,x in enumerate(published,1):
        lease.append(record(r,x,i))
        b=(i-1)*3+2
        chain(y[b-1]["stamp"],x["At"],y[b]["stamp"])
        if i>1:need(y[b-1]["stamp"]["UTC"]<x["Source"]["At"],"source_order")
        for role,field in (("client","First"),("target","Second")):
            rows=logs[role]
            need(rows[b]["data"]==h(x) and rows[b+1]["data"]==h(y[b+1]["data"]),"head")
            if i==2:need(rows[b+2]["data"]==h(x),"revoke")
            times=[]
            for k,phase in ((b+1,"loaded"),(b+2,"done")):
                ack=y[k]["data"][field]
                v=ack["Attestation"];times.append(clock(v["At"]))
                equal(v,dict(Actor=r[role.title()],Identity=h(r),Head=h(x),Phase=phase,At=v["At"]),"ack")
                sig(r[role.title()]["Key"],"phase",v,ack["Proof"])
            chain(y[b]["stamp"],rows[b]["stamp"],times[0],y[b+1]["stamp"],rows[b+1]["stamp"],rows[b+2]["stamp"],times[1],y[b+2]["stamp"])
            need(times[1]["UTC"]+SLACK<min(lease),"stale_attestation")
    for role in ROLES:need(logs[role][-1]["data"]==h(published),"sealed")
    return published,lease
def tcp(r,logs):
    published,lease=check_history(r,logs)
    rows=[];nonces=set();sockets={};issues=[];cookies=set()
    for i,pos in ((1,4),(3,10)):
        for name,other,direction in (("client","target","in"),("target","client","out")):
            src,dst=logs[name][pos],logs[other][pos]
            a,b=src["data"]["Sent"],dst["data"]["Received"]
            for field in ("Request","Reply"):equal(a[field],b[field],"observation_pair")
            sa,sb=a["Wire"],b["Wire"]
            need(sa["Local"]==sb["Remote"] and sa["Remote"]==sb["Local"]==8080 and 0<sa["Local"]<65536,"ports")
            for w in (sa,sb):need(finite(w["Cookie"]),"cookie")
            if i==1:
                sockets[direction]=(sa,sb)
                cookies.update((sa["Cookie"],sb["Cookie"]))
            else:need(sockets[direction]==(sa,sb),"reconnection")
            q=a["Request"]; p=q["Packet"]; ack=a["Reply"]; v=ack["Receipt"]
            sig(r[name.title()]["Key"],"tcp",p,q["Proof"])
            sig(r[other.title()]["Key"],"reply",v,ack["Proof"])
            need(v["Packet"]==h(q),"packet_hash")
            need(p["Nonce"] not in nonces and b64(p["Nonce"],24),"nonce")
            nonces.add(p["Nonce"])
            equal(p,dict(Identity=h(r),Direction=direction,Nonce=p["Nonce"],Round=i,At=p["At"],
                    Grants=[published[g]["Decision"] for g in ([0] if i==1 else [0,2])]),"grants")
            t=p["At"];end=a["Done"]
            chain(logs[name][pos-1]["stamp"],t,v["Read"],v["Checked"],end,src["stamp"])
            chain(logs[other][pos-1]["stamp"],v["Read"],v["Checked"],b["Done"],dst["stamp"])
            dtmax=end["Hi"]-t["Lo"]
            floor=min(lease[:i])-max(t["UTC"],v["Read"]["UTC"],v["Checked"]["UTC"],end["UTC"],b["Done"]["UTC"])
            need(floor>SLACK,"expired_lease")
            need(v["Checked"]["Hi"]-t["Lo"]<LIMIT,"expired_frame")
            if dtmax>=LIMIT:issues.append(direction+"_late_reply_"+str(i))
            expected=["accepted"] if i==1 else ["stale_generation","accepted"]
            if v["Verdicts"]!=expected:issues.append(direction+"_verdict_"+str(i))
            rows.append(dict(direction=direction,round=i,verdicts=v["Verdicts"],rtt_upper_ns=dtmax,
                        receiver_ns=v["Checked"]["Hi"]-t["Lo"],lease_remaining_ns=floor,
                        frame_remaining_at_verdict_ns=LIMIT-(v["Checked"]["Hi"]-t["Lo"])))
    need(len(cookies)==4,"socket_identity")
    return rows,issues

def check_bundle(root,pin,digest):
    manifest=(root/"SHA256SUMS").read_bytes()
    need(sha(manifest)==pin,"archive_pin")
    files={"status.json","render.json","roster.json"}|{a+"."+ext for a in ROLES for ext in
            ("created.json","start.json","id.json","intro.json","log")}
    found=set()
    for line in manifest.decode().splitlines():
        sign,name=line.split("  ./")
        need(name in files and name not in found,"file_set")
        found.add(name)
        path=root/name
        need(not path.is_symlink() and path.is_file() and sha(path.read_bytes())==sign,"file_hash")
    need(files==found and set(x.name for x in root.iterdir())==files|{"SHA256SUMS"},"archive")
    read=lambda file:load((root/file).read_bytes())
    state=read("status.json")
    need(state["stage"]=="sealed" and state["exit"]==0 and state["scope"] is True,"session")
    r=read("roster.json");cfg=read("render.json")
    run=r["Run"]
    target=render.render(run,cfg["node"],cfg["image"].split("/")[0],digest)
    need(render.dump(target)==(root/"render.json").read_bytes(),"manifest")
    equal(r,dict(Run=cfg["run"],Image=cfg["image"],Cluster=state["cluster"],NS=state["namespace"],Namespace=cfg["ns"],
        JournalNamespace=cfg["sys"],JournalNS=state["journal_namespace"],Node=state["node"],Boot=state["boot"],
        Journal=r["Journal"],Client=r["Client"],Target=r["Target"],Source=r["Source"]),"roster")
    uids=[r[n] for n in ("Cluster","NS","JournalNS","Node","Boot")]+[r[role.title()]["UID"] for role in ROLES]
    need(len(set(uids))==8 and all(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",u) for u in uids),"uids")
    need(len({r[a.title()]["IP"] for a in ROLES})==3 and len({r[a.title()]["Key"] for a in ROLES}|{r["Source"]})==4,"keys")
    logs={}
    for role in ROLES:
        who=r[role.title()]; ip=ipaddress.ip_address(who["IP"])
        need(ip.version==4 and ip.is_private and not ip.is_loopback and who["Role"]==role,"endpoint")
        runpod=read(role+".created.json")
        need(runpod["uid"]==who["UID"] and runpod["name"]==run+"-"+role and runpod["namespace"]==cfg[role]["metadata"]["namespace"],"creation")
        runtime=[]
        for ext,phase in (("start","Running"),("id","Succeeded")):
            pod=read(role+"."+ext+".json")
            m,s,v=pod["metadata"],pod["spec"],pod["status"]
            need(all(runpod[k]==m[k] for k in ("name","namespace","uid")) and m["labels"][render.LABEL]==run and
                 not m["ownerReferences"] and not m["deletionTimestamp"] and s["nodeName"]==cfg["node"],"subject")
            need(s["serviceAccountName"]=="workload" and s["automountServiceAccountToken"] is False and
                 not any(s.get(k) for k in ("hostPID","hostNetwork","hostIPC","initContainers","ephemeralContainers")) and
                 len(s["containers"])==1 and s["restartPolicy"]=="Never","security")
            c=s["containers"][0]
            need(c["image"]==cfg["image"] and c["name"]==role and c["securityContext"]==target[role]["spec"]["containers"][0]["securityContext"],"executable")
            env={e["name"]:e.get("value") for e in c["env"]}
            want={"RUN":run,"ROLE":role,"IMAGE":cfg["image"],"POD_UID":None,"POD_IP":None,"NS":None}
            if role!="journal":
                journal=r["Journal"];want.update(SOURCE_KEY=r["Source"],AUTHORITY_KEY=journal["Key"],AUTHORITY_UID=journal["UID"],AUTHORITY_IP=journal["IP"])
            need(env==want and len(c["env"])==len(want),"pins")
            cs=v["containerStatuses"]
            need(v["phase"]==phase and v["podIP"]==who["IP"] and len(cs)==1 and cs[0]["restartCount"]==0 and
                 cs[0]["name"]==role and re.fullmatch("containerd://[a-f0-9]{64}",cs[0]["containerID"]) and cs[0]["imageID"].endswith(digest),"runtime")
            if phase=="Succeeded":need(cs[0]["state"]["terminated"]["exitCode"]==0,"process_exit")
            runtime.append(cs[0]["containerID"])
        need(runtime[0]==runtime[1],"replaced")
        lines=[load(line) for line in (root/(role+".log")).read_bytes().splitlines()]
        expected=["ready","enrolled"]
        for i in range(3):expected+=(["published","loaded","done"] if role=="journal" else ["loaded","start","revoked" if i==1 else "exchange"])
        need([line["kind"] for line in lines]==expected+["sealed"],"coverage")
        chain(*(line["stamp"] for line in lines))
        intro=read(role+".intro.json")
        need(intro==lines[0]["data"]==dict(Self=who,Source=r["Source"] if role=="journal" else ""),"bootstrap")
        proposal=lines[1]["data"]
        equal(proposal["R"],r,"enrollment")
        sig(r["Journal"]["Key"],"roster",r,proposal["Proof"])
        logs[role]=lines
    def times(v):
        if type(v) is list:
            for obj in v: yield from times(obj)
        if type(v) is dict:
            if "UTC" in v:yield clock(v)
            else:
                for obj in v.values():yield from times(obj)
    stamps=list(times(logs))
    drift=max(s["UTC"]-s["Lo"] for s in stamps)-min(s["UTC"]-s["Hi"] for s in stamps)
    need(drift<=SLACK,"clock_drift")
    rows,issues=tcp(r,logs)
    return dict(run=run,verdict="FAIL" if issues else "PASS",issues=issues,mode="intra_node_signed_lab_journal",
                boot_sha256=sha(r["Boot"].encode()),node_sha256=sha(r["Node"].encode()),cluster_sha256=sha(r["Cluster"].encode()),
                manifest_sha256=pin,clock_span_ns=drift,observations=rows,
                controller=False,kernel_enforcement=False,durable_journal=False)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("archive",type=Path)
    p.add_argument("--manifest-sha",required=True)
    p.add_argument("--digest",required=True)
    o=p.parse_args()
    try:
        result=check_bundle(o.archive,o.manifest_sha,o.digest)
    except Exception as e:
        k=str(e) if type(e) is ValueError and re.fullmatch("[a-z_]{1,34}",str(e)) else "missing_or_invalid"
        print(json.dumps(dict(verdict="INCONCLUSIVE",reason=k)))
        sys.exit(3)
    print(json.dumps(result,separators=(",",":")))
    sys.exit(0 if result["verdict"]=="PASS" else 2)
