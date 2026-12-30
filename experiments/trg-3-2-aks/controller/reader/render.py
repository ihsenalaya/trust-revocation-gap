"""Read the verified, decompressed private P14 raw.json from stdin.
Emit a private bundle for two short read-only Pods, never the source trace.
"""
import argparse
import base64
import calendar
import datetime
import hashlib
import json
import re
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

FIELDS = ("ClusterUID NamespaceUID Namespace Workload Image Backend JournalNamespace JournalName "
          "JournalUID PublicKeyB64 SourceKeyB64").split()
UID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
HASH = r"[0-9a-f]{64}"
NODE = r"aks-[a-z0-9-]+"
RUN = r"trg32-read-[0-9]{2}"
NS = "trg31-hc-a"
TARGET = "trg31-hc-u"
DIGEST = "sha256:8c07cbfaf0baa3598dd780f788ce88caf74cc26e4d8cf9c0ab73a2fbc337c620"
VERSION = "p1432-rs-journal-b-v1"
SCHEMA = "trg32-reader-pair/v1"


def need(flag, cause):
    if not flag:
        raise ValueError(cause)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def compact(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def unique(items):
    o = dict(items)
    need(len(o) == len(items), "duplicate key")
    return o


def parse(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=lambda _: need(False, "nonfinite"))


def b64(s):
    data = base64.b64decode(s, validate=True)
    need(base64.b64encode(data).decode() == s, "base64")
    return data


def ts(t):
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z", t)
    need(m, "UTC")
    dt = datetime.datetime.strptime(m[1], "%Y-%m-%dT%H:%M:%S")
    return calendar.timegm(dt.timetuple())*10**9 + int((m[2] or "").ljust(9,"0"))


def scope_hash(cfg):
    need(set(cfg) == set(FIELDS) and all(type(v) is str and v.isascii() for v in cfg.values()), "scope fields")
    return sha(b"TRG32/scope/v1\n" + compact({k:cfg[k] for k in FIELDS}))


def verified(cfg, data):
    need(set(data) == {"record","signature"}, "signed data")
    raw = data["record"].encode()
    pub = Ed25519PublicKey.from_public_bytes(b64(cfg["PublicKeyB64"]))
    pub.verify(b64(data["signature"]), b"TRG32/decision/v1\n" + scope_hash(cfg).encode() + b"\n" + raw)
    r = parse(raw)
    need(set(r) == set("Binding Generation Version Issued Decided Expires Digest KeyPin State Action".split())
         and set(r["Binding"]) == set("Backend AssessmentUID WorkloadUID Image SpecHash".split()), "record schema")
    b = r["Binding"]
    need(b["Image"] == cfg["Image"] and b["Backend"] == "B" and
         re.fullmatch(HASH,b["SpecHash"]) and re.fullmatch(HASH,r["Digest"]) and
         all(re.fullmatch(UID,b[k]) for k in ("AssessmentUID","WorkloadUID")) and
         r["KeyPin"] == sha(compact(cfg["SourceKeyB64"])), "binding")
    need(type(r["Generation"]) is int and r["Generation"]>0 and type(r["Version"]) is int and
         r["Version"]==ts(r["Issued"])<=ts(r["Decided"])<ts(r["Expires"])<=ts(r["Decided"])+12*10**9, "decision time")
    need((r["State"]=="TRUSTED" and not r["Action"] and ts(r["Expires"])<=r["Version"]+3*10**9) or
         (r["State"]=="REVOKED" and r["Action"]=="evict"), "decision state")
    return r


def project(doc):
    p, cfg = doc["plan"], doc["scope32"]
    scope = scope_hash(cfg)
    need(p["version"] == VERSION and re.fullmatch("v32[a-z0-9-]{1,24}[a-z0-9]", p["attempt"]) and
         p["unit"] in {"p1-long-01","p1-long-02","p1-long-04","p1-long-05","p1-long-06","p1-long-07",
                       "p4-b01-default","p4-b05-sigterm"}, "P14 lineage")
    need(re.fullmatch(r"[a-z0-9]+\.azurecr\.io", p["registry"]) and
         cfg["ClusterUID"]==p["cluster_uid"] and cfg["NamespaceUID"]==p["namespace_uid"] and
         cfg["Namespace"]==TARGET and cfg["Workload"]=="p14-work" and cfg["Backend"]=="B" and
         cfg["Image"] == p["registry"]+"/trg/p5@"+DIGEST and cfg["JournalNamespace"]==NS and
         cfg["JournalName"]=="p14-"+p["attempt"] and cfg["SourceKeyB64"]!=cfg["PublicKeyB64"] and
         all(re.fullmatch(UID,cfg[k]) for k in ("ClusterUID","NamespaceUID","JournalUID")), "P14 scope")
    dep, ata = doc["uids"]
    prefix = "TRG32/v1:"+scope+":"+ata+":"+dep+":"
    signed = {}
    key = Ed25519PublicKey.from_public_bytes(b64(cfg["SourceKeyB64"]))
    for _,_,proof in doc["signed"]:
        msg, raw = proof["statement"], b64(proof["payload_b64"])
        key.verify(b64(proof["signature_b64"]),raw)
        need(parse(raw)==msg and proof["signing_key_b64"]==cfg["SourceKeyB64"] and
             msg["version"]==ts(msg["issued_at"]) and msg["subject"]==cfg["Image"] and
             proof["payload_sha256"]==sha(raw) and sha(raw) not in signed, "source signature")
        signed[sha(raw)] = msg
    entries = doc["commits32"]
    need(len(entries)>=2,"missing trusted predecessor")
    seen=set()
    rv = doc["bootstrap32"]
    last, spec = 0, None
    for i,(_,entry) in enumerate(entries,1):
        need(entry["previous_rv"]==rv and rv and rv not in seen and entry["event"]=="trg32_journal_commit" and
             entry["scope_sha256"]==scope and entry["uid"]==cfg["JournalUID"] and entry["generation"]==i and
             entry["record_sha256"]==sha(entry["data"]["record"].encode()),"P14 chain")
        seen.add(rv)
        rv=entry["rv"]
        need(type(rv) is str and rv and rv not in seen, "CAS resourceVersion")
        r = verified(cfg,entry["data"])
        b = r["Binding"]
        spec = spec or b["SpecHash"]
        msg = signed[r["Digest"]]
        expected = "REVOKED" if i==len(entries) else "TRUSTED"
        intents = {"revoke"} if expected=="REVOKED" else {"grant","renew"}
        need(b["AssessmentUID"]==ata and b["WorkloadUID"]==dep and b["SpecHash"]==spec and
             r["Generation"]==i and r["Version"]==msg["version"]>last and
             r["State"]==expected==msg["status"].upper() and msg["reason"] in {prefix+j for j in intents}, "decision lineage")
        last=r["Version"]
    old = entries[-2][1]["data"]
    final = entries[-1][1]["data"]
    a,anchor,channel,z=doc["terminal32"]
    for cm in (a,z):
        need(cm["uid"]==cfg["JournalUID"] and cm["rv"]==rv and cm["data"]==final, "P14 terminal journal")
    need(anchor["data"]=={"record":final["record"]} and channel["data"]["state"]=="REVOKED" and
         channel["data"]["generation"]==str(len(entries)), "P14 terminal channel")
    req = dict(Scope={k:cfg[k] for k in FIELDS}, Old=old, WithdrawalSHA256=sha(final["record"].encode()),
               Generation=len(entries), RV=rv)
    return req, final


def pod(run, slot, node, boot, image, cfg, payload):
    fields = {"POD_UID":"metadata.uid", "NODE":"spec.nodeName", "NS":"metadata.namespace"}
    env = [dict(name=k,valueFrom=dict(fieldRef=dict(fieldPath=v))) for k,v in fields.items()]
    env += [dict(name=k,value=v) for k,v in (("RUN",run),("BOOT_ID",boot),("READER_INPUT",payload))]
    sc = dict(privileged=False, allowPrivilegeEscalation=False, readOnlyRootFilesystem=True,
              runAsNonRoot=True,runAsUser=10001,runAsGroup=10001,capabilities=dict(drop=["ALL"]),
              seccompProfile=dict(type="RuntimeDefault"))
    c = dict(name="reader",image=image,imagePullPolicy="IfNotPresent",env=env,securityContext=sc,
             resources=dict(requests=dict(cpu="10m",memory="12Mi"),limits=dict(cpu="200m",memory="48Mi")),
             volumeMounts=[dict(name="journal",mountPath="/journal",readOnly=True)])
    cm = dict(name=cfg["JournalName"], optional=False,defaultMode=292,
              items=[dict(key=k,path=k) for k in ("record","signature")])
    spec = dict(nodeName=node,restartPolicy="Never",enableServiceLinks=False,automountServiceAccountToken=False,
                activeDeadlineSeconds=60,terminationGracePeriodSeconds=2,
                containers=[c],volumes=[dict(name="journal",configMap=cm)])
    return dict(apiVersion="v1",kind="Pod",metadata=dict(namespace=NS,name=run+"-"+slot,
                labels={"trg32.io/reader":run,"trg32.io/slot":slot}),spec=spec)


def render(raw, run, image_sha, journal_ns_uid, nodes, node_uids, boots):
    d=parse(raw)
    q, final=project(d)
    need(re.fullmatch(RUN,run) and re.fullmatch(HASH,image_sha) and
         all(len(set(v))==len(v)==2 for v in (nodes,node_uids,boots)) and
         set(nodes)==set(d["plan"]["nodes"]) and all(re.fullmatch(NODE,n) for n in nodes) and
         all(re.fullmatch(UID,k) for k in [journal_ns_uid,*node_uids,*boots]), "inventory")
    c=q["Scope"]
    need(journal_ns_uid not in (c["NamespaceUID"],c["ClusterUID"],c["JournalUID"]), "namespace")
    payload=base64.b64encode(compact(q)).decode()
    image=d["plan"]["registry"]+"/trg/reader@sha256:"+image_sha
    slots=[]
    for i, slot in enumerate(("first","second")):
        body=pod(run,slot,nodes[i],boots[i],image,c,payload)
        slots.append(dict(node=nodes[i],node_uid=node_uids[i],boot=boots[i],slot=slot,pod=body))
    return dict(schema=SCHEMA,run=run,parent=d["plan"]["unit"],parent_sha256=sha(raw),cluster=c["ClusterUID"],
                ns_uid=journal_ns_uid,target_ns_uid=c["NamespaceUID"],journal=c["JournalName"],
                journal_uid=c["JournalUID"],rv=q["RV"],final=final,image=image,readers=slots)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for k in ("run","image-sha","journal-ns-uid"):
        cli.add_argument("--"+k,required=True)
    for k in ("nodes","node-uids","boots"):
        cli.add_argument("--"+k,nargs=2,required=True)
    out=render(sys.stdin.buffer.read(),**vars(cli.parse_args()))
    sys.stdout.buffer.write(compact(out)+b"\n")
