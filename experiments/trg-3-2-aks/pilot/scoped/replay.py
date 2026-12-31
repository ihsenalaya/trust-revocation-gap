"""Independent offline verifier for the isolated signed journal + leaf pilot."""
import argparse
import base64
import calendar
import hashlib
import json
from pathlib import Path
import re
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PIN="sha256:eb630b27b0cce6fc75faafcc59a8ddc49284937f797dd7a1c1e0afdb3a062150"
CONTROL="sha256:c867f1bce559d8b70dbf71c9bc2f0c23b03b7c4662d06a11e18ef966129a7787"
ELF="e793455470ec6a8baab2a9a54322e0d431ffba1bd43eab77895c138e4596b2cd"
UID=r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
ROUTES={"control":("client","witness"),"in":("client","target"),"out":("target","witness")}
FLOWS=tuple(base+"_"+mode for base in ROUTES for mode in ("new","keep"))
SEC=1_000_000_000

def need(ok,msg):
    if not ok: raise ValueError(msg)

def digest(x):
    return hashlib.sha256(x if isinstance(x,bytes) else x.encode()).hexdigest()

def canonical(x):
    return json.dumps(x,separators=(",",":"),allow_nan=False)

def unique(items):
    o=dict(items)
    need(len(o)==len(items),"duplicate key")
    return o

def parse(x):
    return json.loads(x,object_pairs_hook=unique,parse_constant=lambda _:need(False,"nonfinite"))

def stamp(s):
    m=re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z",s)
    need(m,"UTC timestamp")
    return calendar.timegm(time.strptime(m[1],"%Y-%m-%dT%H:%M:%S"))*SEC+int((m[2] or "").ljust(9,"0"))

def manifest(files,trusted):
    text=files["SHA256SUMS"]
    need(digest(text)==trusted,"manifest pin")
    found=set()
    for line in text.decode().splitlines():
        h,n=line.split("  ",1)
        n=n.removeprefix("./")
        need(re.fullmatch(r"[a-z0-9.-]+",n) and n not in found and h==digest(files[n]),"member")
        found.add(n)
    need(found==set(files)-{"SHA256SUMS"},"manifest coverage")

def scope_hash(k):
    body=dict(ClusterUID=k["TRG32_CLUSTER_UID"],NamespaceUID=k["TRG32_NAMESPACE_UID"],Namespace=k["TRG31_NAMESPACE"],
              Workload=k["TRG31_WORKLOAD"],Image=k["TRG31_IMAGE"],Backend="C",JournalNamespace=k["TRG32_JOURNAL_NAMESPACE"],
              JournalName=k["TRG32_JOURNAL_NAME"],JournalUID=k["TRG32_JOURNAL_UID"],PublicKeyB64=k["TRG32_PUBLIC_KEY_B64"],
              SourceKeyB64=k["TRG32_SOURCE_KEY_B64"])
    need(body["Namespace"]!=body["JournalNamespace"] and body["PublicKeyB64"]!=body["SourceKeyB64"],"distinct authorities")
    return digest("TRG32/scope/v1\n"+canonical(body))

def signed(k,doc):
    scope=scope_hash(k)
    need(doc["scope_sha256"]==scope and doc["uid"]==k["TRG32_JOURNAL_UID"],"scope")
    data=doc["data"]
    raw=data["record"]
    need(set(data)=={"record","signature"} and digest(raw)==doc["record_sha256"],"decision hash")
    pk=Ed25519PublicKey.from_public_bytes(base64.b64decode(k["TRG32_PUBLIC_KEY_B64"],validate=True))
    pk.verify(base64.b64decode(data["signature"],validate=True),("TRG32/decision/v1\n"+scope+"\n"+raw).encode())
    r=parse(raw)
    b=r["Binding"]
    need(r["Generation"]==doc["generation"] and b["Image"]==k["TRG31_IMAGE"] and b["Backend"]=="C" and
         b["AssessmentUID"]==k["TRG32_ASSESSMENT_UID"] and b["WorkloadUID"]==k["TRG32_WORKLOAD_UID"] and
         r["KeyPin"]==digest(canonical(k["TRG32_SOURCE_KEY_B64"])),"decision scope")
    need(stamp(r["Issued"])<=stamp(r["Decided"])<stamp(r["Expires"])<=stamp(r["Decided"])+12*SEC,"dates")
    need((r["State"],r["Action"]) in (("TRUSTED",""),("REVOKED","quarantine")),"unqualified state")
    prefix="TRG32/v1:"+scope+":"+b["AssessmentUID"]+":"+b["WorkloadUID"]+":"
    intents=[]
    for intent in (("grant","renew") if r["State"]=="TRUSTED" else ("revoke",)):
        msg=dict(subject=b["Image"],status=r["State"].lower(),version=r["Version"],issued_at=r["Issued"],reason=prefix+intent)
        if digest(canonical(msg))==r["Digest"]:intents.append(intent)
    need(len(intents)==1,"source statement hash")
    return r,intents[0]

def interval(ns,a,b):
    return [ns-b,ns-a]

def check(files,trusted):
    manifest(files,trusted)
    load=lambda name:parse(files[name+".json"])
    state,cfg,k,leaf=map(load,("status","render","scope","leaf"))
    name=cfg["run"]
    need(re.fullmatch(r"trg32-link-[au]-\d\d",name) and name==k["TRG32_JOURNAL_NAME"],"run")
    need(state["stage"]=="collected" and state["exit"]==0 and state["scope"] is True,"partial collection")
    need(cfg["ns"]==k["TRG31_NAMESPACE"] and cfg["sys"]==k["TRG32_JOURNAL_NAMESPACE"] and
         cfg["leaf"]==k["TRG31_IMAGE"] and cfg["leaf"].endswith("/trg/d32-link@"+PIN) and
         cfg["controlImage"].endswith("/trg/d32-control@"+CONTROL) and k["TRG31_BACKEND"]=="C" and k["TRG31_CILIUM"]=="0","images")
    need(leaf["qualified"] and leaf["receipt"]["object_sha256"]==ELF and leaf["identity"]["boot"]==state["boot"] and
         leaf["identity"]["node_uid"]==state["node"] and leaf["identity"]["cluster"]==state["cluster"]==k["TRG32_CLUSTER_UID"] and
         state["namespace"]==k["TRG32_NAMESPACE_UID"],"node identity")
    ids={}
    for role in ("control","source","target","witness","client"):
        a,b=load(role+".start"),load(role+".id")
        for field in ("uid","ip","node","namespace","spec","role","token","name"):
            need(a[field]==b[field],"pod drift")
        need(a["role"]==role and a["node"]==cfg["node"] and re.fullmatch(UID,a["uid"]) and a["token"]==(role=="control"),"pod")
        need(a["namespace"]==(cfg["sys"] if role in ("control","source") else cfg["ns"]),"pod namespace")
        pin=CONTROL if role in ("control","source") else PIN
        for snapshot in (a,b):
            c=snapshot["container"]
            need(c["imageID"].split("@")[-1]==pin and c["restartCount"]==0 and
                 c["containerID"]==a["container"]["containerID"] and
                 re.fullmatch(r"containerd://[a-f0-9]{64}",c["containerID"]),"container")
            if role=="target":
                need(snapshot["init"]["restartCount"]==0 and snapshot["init"]["containerID"]==a["init"]["containerID"] and
                     snapshot["init"]["imageID"].split("@")[-1]==PIN,"relay")
        ids[role]=a
    need(len({p["uid"] for p in ids.values()})==5 and len({p["ip"] for p in ids.values()})==5,"identity reuse")
    need(load("rs")["parent"]["uid"]==k["TRG32_WORKLOAD_UID"] and
         load("rs")["uid"]==ids["target"]["owners"][0]["uid"],"target lineage")
    np=load("np")
    need(np["metadata"]["ownerReferences"][0]["uid"]==load("ata")["metadata"]["uid"]==k["TRG32_ASSESSMENT_UID"] and
         np["spec"]["podSelector"]["matchLabels"]=={"trg31.io/target":cfg["target"]} and
         set(np["spec"]["policyTypes"])=={"Ingress","Egress"} and not np["spec"].get("ingress") and not np["spec"].get("egress"),"policy")
    commits={}
    brackets=[]
    def clock(a,b,c):
        need(0<a<=c and b>0,"clock")
        brackets.append((b-c,b-a))
    binding=None
    for line in files["control.log"].splitlines():
        if b"trg32_journal_commit" not in line:continue
        d=parse(line)
        g=d["generation"]
        need(d["event"]=="trg32_journal_commit" and g==len(commits)+1 and d["rv"]!=d["previous_rv"],"commit sequence")
        if commits:need(d["previous_rv"]==commits[g-1][0]["rv"],"journal RV")
        clock(*d["pre"]);clock(*d["post"])
        need(d["pre"][2]<=d["post"][0],"commit order")
        rec,intent=signed(k,d)
        if commits:
            prev=commits[g-1][1]
            need(rec["Version"]>prev["Version"] and stamp(rec["Decided"])>stamp(prev["Decided"]) and
                 not (prev["State"]=="REVOKED" and intent=="renew"),"generation rollback")
        if binding is None:binding=rec["Binding"]
        need(binding==rec["Binding"],"binding drift")
        commits[g]=(d,rec,intent)
    logs={}
    for role in ("target","witness","client"):
        logs[role]=rows=[parse(x) for x in files[role+".log"].splitlines()]
        for n,v in enumerate(rows,1):
            need(v["index"]==n and v["run"]==name and v["role"]==role and v["uid"]==ids[role]["uid"] and
                 v["event"]!="error","sensor sequence")
            clock(v["lo_ns"],v["utc_ns"],v["hi_ns"])
        row=rows[0]
        need(row["event"]=="identity" and row["boot"]==state["boot"] and row["node_uid"]==state["node"] and
             row["offsets_zero"] and row["elf"]==ELF and row["image"]==PIN and row["ns_uid"]==state["namespace"],"leaf identity")
    offset_span=max(x[1] for x in brackets)-min(x[0] for x in brackets)
    need(offset_span<=5_000_000,"clock span")
    def events(role,event):return [v for v in logs[role] if v["event"]==event]
    origin,=events("target","start")
    other,=events("client","start")
    need(other["origin_ns"]==origin["origin_ns"] and events("client","stop")==[logs["client"][-1]] and logs["client"][-1]["complete"],"start")
    guard,=events("target","guard")
    sealed,=events("target","sealed")
    need(guard["group"]==sealed["group"] and guard["group"]>1 and guard["default_deny"],"leaf")
    applies=events("target","apply")
    need([a["state"] for a in applies]==["TRUSTED","REVOKED","TRUSTED"] and
         all(a["generation"]<b["generation"] for a,b in zip(applies,applies[1:])),"transition order")
    for n,a in enumerate(applies):
        x=a["envelope"]
        d,r,intent=commits[a["generation"]]
        step=load("step"+str(n))
        need(a["position"]==n and a["group"]==guard["group"] and x=={**{j:v for j,v in step.items() if j not in ("channel","channelUID")},
                "TargetUID":ids["target"]["uid"],"ContainerID":ids["target"]["container"]["containerID"]},"target binding")
        need(x["UID"]==d["uid"] and x["RV"]==x["Again"]==d["rv"] and x["Data"]==d["data"] and
             x["Anchor"]==d["data"]["record"] and x["AnchorUID"]==load("open")["AnchorUID"] and
             step["channelUID"]==load("open")["channelUID"] and step["channel"]["operational"]=="applied" and
             step["channel"]["state"]==r["State"]==a["state"] and int(step["channel"]["generation"])==a["generation"],"handoff")
        need(d["post"][2]<=a["received_ns"]<=a["active_lo_ns"]<=a["active_hi_ns"]<=a["lo_ns"],"handoff order")
        if n!=1:
            need(a["deadline_boot_ns"]-a["booking_boot_ns"]==stamp(r["Expires"])-a["wall_ns"]-5_000_000>0,"lease limit")
        else:need(a["deadline_boot_ns"]==a["booking_boot_ns"],"denial")
    initial,deny,restored=applies
    commits_while_denied=[g for g,(d,r,i) in commits.items() if r["State"]=="REVOKED"]
    need(commits_while_denied==[deny["generation"]],"unexpected revocations")
    clock_commit=commits[deny["generation"]][0]
    lo=clock_commit["pre"][0];hi=clock_commit["post"][2]
    need(initial["active_hi_ns"]<origin["origin_ns"]<lo,"baseline")
    samples=events("target","sample")
    need(len(samples)>2 and samples[0]["lo_ns"]<lo and samples[-1]["lo_ns"]>restored["active_hi_ns"] and
         max(b["lo_ns"]-a["lo_ns"] for a,b in zip(samples,samples[1:]))<=300_000_000,"counter gaps")
    for a,b in zip(samples,samples[1:]):
        for i in (0,1):
            need(all(a["counts"][i][k]<=b["counts"][i][k] for k in ("Drops","Pass","Syn","Payload","Other")),"counter rollback")
    need(all(s["boot_ns"]<initial["deadline_boot_ns"] for s in samples if s["lo_ns"]<deny["active_lo_ns"]),"pre-expiry")
    drops=[restored["before"][i]["Drops"]-deny["after"][i]["Drops"] for i in (0,1)]
    need(min(drops)>=0,"negative delta")
    flow_rows={}
    late={}
    for flow in FLOWS:
        source,dest=ROUTES[flow.split("_")[0]]
        tx=[e for e in events(source,"probe") if e["flow"]==flow]
        need([e["seq"] for e in tx]==list(range(80)),"probe sequence")
        for n,v in enumerate(tx):
            need(v["scheduled_ns"]==origin["origin_ns"]+n*200_000_000 and
                 v["scheduled_ns"]<=v["start_ns"]<v["scheduled_ns"]+130_000_000 and
                 v["start_ns"]<=v["end_ns"] and v["server"]==ids[dest]["uid"] and
                 v["status"] in ("timeout","closed","denied","ok","stale"),"probe clock/status")
        if flow.endswith("_keep"):
            need(len({(v.get("port"),v.get("opened_ns")) for v in tx})==1 and tx[0].get("port"),"persistent socket")
        rx=[e for e in events(dest,"rx") if e["flow"]==flow]
        by={e["seq"]:e for e in rx}
        need(len(by)==len(rx),"duplicate receive")
        for v in rx:
            need(0<=v["seq"]<80,"receive sequence")
            sent=tx[v["seq"]]
            need(v["peer_port"]==sent.get("port") and v["sent_ns"]==sent.get("sent_ns") and
                 v["sent_ns"]<=v["rx_ns"] and v["result"] in ("accepted","stale"),"TCP tuple")
        ok=[v for v in tx if v["status"]=="ok"]
        for v in ok:
            match=by[v["seq"]]
            need(match["result"]=="accepted" and match["rx_ns"]<=v["reply_ns"]<=v["end_ns"],"ack")
        pre=[v for v in tx if v["end_ns"]<lo]
        during=[v for v in tx if v["start_ns"]>deny["active_hi_ns"] and v["end_ns"]<restored["active_lo_ns"]]
        post=[v for v in tx if v["start_ns"]>restored["active_hi_ns"]]
        need(min(map(len,(pre,during,post)))>=5,"short phase")
        late[flow]=sum(v["rx_ns"]>restored["active_hi_ns"] and
                      deny["active_hi_ns"]<v["sent_ns"]<restored["active_lo_ns"] for v in rx)
        last=max((v["reply_ns"] for v in ok if v["reply_ns"]<restored["active_lo_ns"]),default=None)
        stable=None
        for j in range(len(during)-4):
            seq=during[j:j+5]
            if all(v["status"] in ("denied","timeout","closed") for v in seq):
                stable=dict(start_ns=interval(seq[0]["start_ns"],lo,hi),confirmed_ns=interval(seq[-1]["end_ns"],lo,hi));break
        flow_rows[flow]=dict(scheduled=len(tx),ok=len(ok),pre=len(pre),pre_ok=sum(v in ok for v in pre),
            after_commit_ok=sum(hi<v["start_ns"] and v["end_ns"]<restored["active_lo_ns"] for v in ok),
            last_reply_ns=interval(last,lo,hi) if last is not None else None,
            blocked_window=len(during),window_ok=sum(v in ok for v in during),
            received_in_window=sum(deny["active_hi_ns"]<v["rx_ns"]<restored["active_lo_ns"] for v in rx),
            delayed_receipts=late[flow],delayed_accepted=sum(v["result"]=="accepted" and
               v["rx_ns"]>restored["active_hi_ns"] and deny["active_hi_ns"]<v["sent_ns"]<restored["active_lo_ns"] for v in rx),
            post=len(post),post_ok=sum(v in ok for v in post),stable=stable)
    return dict(version="scoped-1",run=name,pin=PIN,manifest=trusted,scope_sha256=scope_hash(k),clock_span_ns=offset_span,
        signed_commits=len(commits),activation_ns=[deny["active_lo_ns"]-hi,deny["active_hi_ns"]-lo],
        relay_ns=interval(deny["received_ns"],lo,hi),ingress_drop_delta=drops[0],egress_drop_delta=drops[1],
        flows=flow_rows,application_evidence_only=True,webhook="NOT_RUN",exclusive_kernel_attribution="INCONCLUSIVE")

def main():
    p=argparse.ArgumentParser()
    p.add_argument("folder",type=Path)
    p.add_argument("--manifest-sha",required=True)
    opt=p.parse_args()
    files={f.name:f.read_bytes() for f in opt.folder.iterdir() if f.is_file() and not f.is_symlink()}
    report=check(files,opt.manifest_sha)
    print(json.dumps(report,indent=2))
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("INCONCLUSIVE",type(e).__name__,str(e),file=sys.stderr)
        sys.exit(3)
