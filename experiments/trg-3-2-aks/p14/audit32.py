"""Replay P14/3.2 from both byte dictionaries and an independently supplied deployment receipt."""
import base64
import calendar
import datetime
import hashlib
import json
from pathlib import Path
import re
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0,str(Path(__file__).resolve().parent))
import render32 as r

sha=lambda b:hashlib.sha256(b).hexdigest()
raw=lambda v:json.dumps(v,separators=(",",":")).encode()
decode=lambda s:base64.b64decode(s,validate=True)
NS=10**9


def need(v,reason):
    if not v:
        raise ValueError(reason)


def ts(v):
    a,digits=re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z",v).groups()
    dt=datetime.datetime.strptime(a,"%Y-%m-%dT%H:%M:%S")
    return calendar.timegm(dt.timetuple())*NS+int((digits or "").ljust(9,"0"))


def point(row):
    need(len(row)==3 and all(type(x) is int and x>0 for x in row) and row[0]<=row[2],"sample")
    return row[1]


def journal(d,old,cluster,ns):
    p=d["plan"]
    scope=d["scope32"]
    # Rebuild in Go struct order, independent of sorted storage encoding.
    cfg=dict(ClusterUID=cluster,NamespaceUID=ns,Namespace="trg31-hc-u",Workload="p14-work",
             Image=p["registry"]+"/trg/p5@"+old.DIGEST,Backend="B",JournalNamespace="trg31-hc-a",
             JournalName="p14-"+p["attempt"],JournalUID=scope["JournalUID"],PublicKeyB64=scope["PublicKeyB64"],
             SourceKeyB64=d["signed"][0][2]["signing_key_b64"])
    need(scope==cfg and re.fullmatch(r.UUID,cfg["JournalUID"]) and cfg["PublicKeyB64"]!=cfg["SourceKeyB64"],"scope")
    scope_hash=sha(b"TRG32/scope/v1\n"+raw(cfg))
    proof_key=Ed25519PublicKey.from_public_bytes(decode(cfg["PublicKeyB64"]))
    dep,ata=d["uids"]
    prefix="TRG32/v1:"+scope_hash+":"+ata+":"+dep+":"
    signed={}
    renewed=False
    for _,_,proof in d["signed"]:
        msg=proof["statement"]
        intent=msg["reason"].removeprefix(prefix)
        need(msg["reason"]==prefix+intent and ts(msg["issued_at"])==msg["version"],"reason")
        if msg["status"]=="revoked":
            need(intent=="revoke","not-revoked")
        else:
            need(intent in ("grant","renew") and (intent=="renew" or not renewed),"renewal")
            renewed=intent=="renew"
        signed[proof["payload_sha256"]]=msg
    commits=d["commits32"]
    marks=[old.read(txt) for _,txt in d["operator"] if txt.strip().startswith("{")]
    need(len(commits)==len(marks)>=2,"missing-commit")
    rv=d["bootstrap32"]
    seen={rv}
    last_time=last_version=0
    digest=None
    for i,((received,e),mark) in enumerate(zip(commits,marks),1):
        need(e["event"]=="trg32_journal_commit" and e["scope_sha256"]==scope_hash and
             e["uid"]==cfg["JournalUID"] and e["previous_rv"]==rv and e["rv"] not in seen
             and e["rv"] and e["generation"]==mark["generation"]==i,"cas-chain")
        rv=e["rv"]
        seen.add(rv)
        left,right=point(e["pre"]),point(e["post"])
        need(last_time<=mark["utc_ns"]<=left<=right<=point(received) and
             mark["mono_after_ns"]<=e["pre"][0]<=e["pre"][2]<=e["post"][0]<=e["post"][2]<=received[0],"commit-order")
        last_time=right
        data=e["data"]
        need(set(data)=={"record","signature"} and sha(data["record"].encode())==e["record_sha256"],"commit-hash")
        proof_key.verify(decode(data["signature"]),b"TRG32/decision/v1\n"+scope_hash.encode()+b"\n"+data["record"].encode())
        rec=old.read(data["record"])
        binding=rec["Binding"]
        need(rec["Generation"]==i and rec["State"]==mark["state"] and binding["Backend"]=="B"
             and binding["Image"]==cfg["Image"] and binding["WorkloadUID"]==dep and binding["AssessmentUID"]==ata
             and re.fullmatch("[a-f0-9]{64}",binding["SpecHash"]),"commit-binding")
        digest=digest or binding["SpecHash"]
        need(binding["SpecHash"]==digest and rec["KeyPin"]==sha(raw(cfg["SourceKeyB64"])),"spec-pin")
        msg=signed[rec["Digest"]]
        issued=ts(rec["Issued"])
        decided=ts(rec["Decided"])
        expires=ts(rec["Expires"])
        need(msg["version"]==rec["Version"]==issued and last_version<issued<=decided<=left and
             decided<expires<=decided+12*NS and msg["status"].upper()==rec["State"],"signed-decision")
        last_version=issued
        if i<len(commits):
            need(rec["State"]=="TRUSTED" and rec["Action"]=="" and expires<=issued+3*NS,"grant")
        else:
            need(rec["State"]=="REVOKED" and rec["Action"]=="evict" and left>=d["commit"][1],"withdrawal")
    one,anchor,pub,two=d["terminal32"]
    for entry in (one,anchor,pub,two):
        need(last_time<=point(entry["before"])<=point(entry["after"]),"read-order")
        last_time=point(entry["after"])
    need(one["uid"]==two["uid"]==cfg["JournalUID"] and one["rv"]==two["rv"]==rv
         and one["data"]==two["data"]==data and anchor["data"]=={"record":data["record"]},"terminal-journal")
    x=pub["data"]
    need(x["state"]=="REVOKED" and x["generation"]==str(len(commits)) and
         x["assessmentUID"]==ata and x["workloadUID"]==dep and x["backend"]=="B" and
         x["image"]==cfg["Image"] and x["decidedAt"]==rec["Decided"] and x["expiresAt"]==rec["Expires"]
         and x["operational"] in ("applied","pending","failed"),"terminal-channel")
    return dict(commits_verified=len(commits),generation=rec["Generation"],record_sha256=e["record_sha256"],
                decision_persisted_after_source_ns=[left-d["commit"][1],right-d["t0"][1]],
                operational=x["operational"],scope_sha256=scope_hash)


def unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root):
    root=Path(aks_root)
    lib,fx=r.parent(root)
    old=fx.base("audit")
    o,d,result=old.unpack(a,b,unit,attempt)
    p=d["plan"]
    need(re.fullmatch(r.ATTEMPT,attempt) and p["version"]==r.STRATUM and p["fixed_binary"]==lib.pin(operator_sha)
         and p["collector_image"]==p["registry"]+"/trg/p1432@sha256:"+lib.pin(image_sha)
         and p["cluster_uid"]==cluster_uid and p["namespace_uid"]==namespace_uid and
         p["patch"]==lib.lock() and p["build_inputs"]==r.context.materialize(root,None) and
         p["prior"]==r.prior(lib,unit) and p["baseline_raw_sha256"]==lib.baseline(unit),"lineage")
    need(o["input"]==sha(json.dumps(p,sort_keys=True,separators=(",",":")).encode()),"opening")
    need(p["scripts"]=={k:sha(v.encode()) for k,v in r.code(lib,operator_sha).items()},"collector")
    return old,fx,d,result


def verify(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root=r.context.AKS):
    old,fx,d,result=unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    old.BINARY=operator_sha
    summary=old.verify(a,b,unit,attempt)
    native=fx.base("replay").evaluate(d)
    need(all(sorted(v)==sorted(result[k]) if k=="clock_range_ns" else v==result[k]
             for k,v in native.items()),"native")
    summary.update(fx.origin(d))
    summary.update(fx.barrier(d))
    summary.update(journal(d,old,cluster_uid,namespace_uid))
    summary.update(stratum=r.STRATUM,prior=d["plan"]["prior"],baseline_raw_sha256=d["plan"]["baseline_raw_sha256"],
                   operator_sha256=operator_sha,image_sha256=image_sha)
    summary["replacement_test"]=("FAIL" if summary["new_api_uids"] or summary["new_linux_instances"] or
             summary["restarts_same_uid"] or summary["status"]=="failed" else
             "PASS" if summary["status"]=="ok" and summary["strict"] and summary["final_ready"]
             and summary["operational"]=="applied" else "INCONCLUSIVE")
    return summary


def receipt(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root=r.context.AKS):
    old,_,d,result=unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    if result["status"]!="invalid":
        verify(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    return old.receipt(a,b,unit,attempt)


def cleanup(receipt,aks_root=r.context.AKS):
    """The signed journal is preserved. Only retire its scoped RBAC and the original P14 objects."""
    lib,fx=r.parent(Path(aks_root))
    need(re.fullmatch(r.ATTEMPT,receipt["attempt"]),"foreign-attempt")
    shell=fx.base("cleanup").script(receipt)
    hook="""record trg31-hc-a rolebindings "$run" /apis/rbac.authorization.k8s.io/v1 '.metadata.labels["trg32.io/p14"]==$run and (.metadata.ownerReferences//[]|length)==0 and .roleRef.name==$run and .roleRef.kind=="Role" and (.subjects|length)==1 and .subjects[0].kind=="ServiceAccount" and .subjects[0].name=="q1-collector" and .subjects[0].namespace=="trg-q1"'
record trg31-hc-a roles "$run" /apis/rbac.authorization.k8s.io/v1 '.metadata.labels["trg32.io/p14"]==$run and (.metadata.ownerReferences//[]|length)==0 and .rules==[{"apiGroups":[""],"resources":["configmaps"],"resourceNames":[$run],"verbs":["get","update"]}]'
"""
    return lib.replace_once(shell,"for k in n0 n1; do",hook+"for k in n0 n1; do")

