"""Two-phase rescue of d88p3/r02 attempt 1 only. No live call on import.

Private Pod entrypoint, with the original P3 audit.py beside this file:
    python3 -I -B /abort/abort_channels.py backup RESULT_SHA256
    python3 -I -B /abort/abort_channels.py remove RESULT_SHA256 RECEIPT_SHA256
No credentials or raw resource identifiers on stdout. No permission changes.
"""
from pathlib import Path
import base64, http.client, os, re, ssl, sys, time
from urllib.parse import quote
sys.path.insert(0,str(Path(__file__).resolve().parent))
import audit as a

NS="trg31-hc-a"
BASE="/api/v1/namespaces/"+NS+"/configmaps"
PRIOR="87f432fcc2aac68c371a5b3de32ebe37dd6f731978cb033c85eebab61b0cbc7b"
STORE="d88p3/r02/residue/"
TARGETS=tuple(f"p3-02-{n:02d}" for n in range(80))
NAMES={f"trg31-{kind}-{n}" for n in TARGETS for kind in ("anchor","decision")}
UUID=re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
COMMAND=re.compile(r"trg31-(?:anchor|decision)-p3-02-[0-7][0-9]")
RV=re.compile(r"[a-zA-Z0-9._:-]{1,128}")
check,sha,decode,pack=a.check,a.sha,a.decode,a.pack

def expected_failure(result,cleanup):
    check(result["id"]=="p3-01-80-2" and result["attempt"]==1 and result["rank"]==2 and
          result["outcome"]=="invalid" and result["complete"] is False and
          result["error"]=="readiness" and result["measurement_started"] is False and
          result["previous_sha256"]==PRIOR and result["operator_exit"]==0 and
          not result.get("forced_stop") and not result.get("unexpected_exit") and
          not result["incident"] and cleanup["complete"] is True,"not_readiness")

def owned(read,expected,prior):
    check(prior==PRIOR and a.HEX.fullmatch(expected) and prior!=expected,"scope")
    first=a.validate_backup(read,1,1,prior)
    check(first["producer_outcome"] in ("ok","censored") and first["cleanup_reported"],"prior")
    receipt,op,plan,result,cleanup,files,clock=a._backup(read,2,1,expected)
    expected_failure(result,cleanup)
    refs=a.verify_plan(plan,2,2,80)
    check(set(refs.values())==set(TARGETS),"targets")
    rows=a.lines(files,"samples.jsonl")
    created={}
    boot={}
    for i,x in enumerate(rows,1):
        check(x["seq"]==i and x["kind"] not in ("barrier","revoke","channels"),"sequence")
        if x["kind"]=="created":
            resource,name,uid,rv=x["data"]
            check((resource,name) not in created and UUID.fullmatch(uid) and rv,"creation")
            created[resource,name]=uid
        if x["kind"]=="bootstrap":
            name,uid,rv=x["data"]
            check(name not in boot and rv and uid==created[a.D,name],"bootstrap")
            boot[name]=uid
    keys={(k,n) for k in (a.A,a.D) for n in TARGETS}
    keys.add(("configmaps","trustgap-controlled-evidence-p3-02"))
    check(set(created)==keys and len(set(created.values()))==len(keys) and set(boot)==set(TARGETS),"cohort")
    deleted={(z["resource"],z["name"]):z["uid"] for z in cleanup["deleted"]}
    check(deleted==created and len(deleted)==len(cleanup["deleted"]),"deletion_proof")
    ident,=a.lines(files,"identity.jsonl")
    check(ident["position"]=="start" and ident["sha256"]==a.BINARY and ident["attempt"]=="p3-02","operator")
    decisions={}
    for ev in a.lines(files,"operator.jsonl"):
        if ev["event"]!="trg31_decision":continue
        n=refs[ev["image"]]
        check(ev["assessmentUID"]==created[a.A,n] and ev["workloadUID"]==created[a.D,n]
              and ev["backend"]=="B" and ev["state"]!="REVOKED","event_uid")
        decisions[n,ev["generation"]]=ev["state"]
    src="raw/p3-02/source/"
    key=files[src+"public.raw"]
    check(len(key)==32,"signing_key")
    seen=set()
    for i,x in enumerate(a.lines(files,src+"access.jsonl"),1):
        check(x["seq"]==i and x["attempt"]=="p3-02" and x["campaign"]=="trg31-d88p3" and
              x["method"]=="GET" and x["route"]=="get" and x["subject"] in refs,"non_get")
        if x["status"]=="OK":
            rec=x["record"]
            st=rec["statement"]
            check(st["status"]=="trusted" and st["subject"]==x["subject"],"source_state")
            seen.add((x["subject"],st["version"],rec["payload_sha256"]))
    claims={}
    for x in a.lines(files,src+"evidence_log.jsonl"):
        st=x["statement"]
        ref=st["subject"]
        check(ref in refs and st["status"]=="trusted" and (ref,st["version"]) not in claims,"issuer")
        claims[ref,st["version"]]=x
    return receipt,created,refs,decisions,key,claims,seen

def parse(raw):
    check(type(raw)==bytes and 0<len(raw)<=a.CAP,"list_size")
    data=decode(raw)
    check(data["apiVersion"]=="v1" and data["kind"]=="ConfigMapList" and
          data["metadata"]["resourceVersion"] and not data["metadata"].get("continue"),"list_shape")
    objs={}
    ids=set()
    for x in data["items"]:
        m=x["metadata"]
        name=m["name"]
        check(name in NAMES and m["namespace"]==NS and name not in objs and
              x.get("kind","ConfigMap")=="ConfigMap" and x.get("apiVersion","v1")=="v1" and
              not m.get("ownerReferences") and not m.get("deletionTimestamp") and
              not m.get("finalizers") and not x.get("binaryData") and
              UUID.fullmatch(m["uid"]) and m["uid"] not in ids and RV.fullmatch(m["resourceVersion"]),"metadata")
        ids.add(m["uid"])
        objs[name]=x
    return objs

def inspect(raw,context):
    receipt,created,refs,decisions,key,claims,seen=context
    objs=parse(raw)
    check(set(objs)==NAMES,"incomplete_set")
    evidence=[]
    keypin=sha(pack(base64.b64encode(key).decode()))
    for ref,n in refs.items():
        ata=created[a.A,n]
        dep=created[a.D,n]
        labels={"trg31.io/assessment":ata,"trg31.io/workload":dep,
                "trg31.io/manager":"controller31","trg31.io/target":n}
        pair={}
        for kind in ("anchor","decision"):
            name=f"trg31-{kind}-{n}"
            obj=objs[name]
            m=obj["metadata"]
            check(m["labels"]==labels,"labels")
            pair[kind]=obj["data"]
            evidence.append(dict(name=name,uid=m["uid"],rv=m["resourceVersion"],sha256=sha(pack(obj)),
                                 ata=ata,workload=dep))
        anchor=decode(pair["anchor"]["record"])
        public=pair["decision"]
        g=anchor["Generation"]
        p=int(public["generation"])
        bind=anchor["Binding"]
        check(bind["Backend"]==public["backend"]=="B" and bind["AssessmentUID"]==public["assessmentUID"]==ata
              and bind["WorkloadUID"]==public["workloadUID"]==dep and bind["Image"]==public["image"]==ref and
              a.HEX.fullmatch(bind["SpecHash"]) and g>=p>=1 and g-p<=1 and
              decisions[n,g]==anchor["State"] and decisions[n,p]==public["state"] and
              public["operational"] in ("applied","pending","failed"),"binding")
        v=anchor["Version"]
        digest=anchor["Digest"]
        check((ref,v,digest) in seen and anchor["KeyPin"]==keypin,"proof_link")
        claim=claims[ref,v]
        payload=pack(claim["statement"])
        check(sha(payload)==digest==claim["payload_sha256"] and a.b64(claim["payload_b64"])==payload and
              a.b64(claim["signing_key_b64"])==key and
              a.utc(claim["statement"]["issued_at"])==a.utc(anchor["Issued"]),"claim_hash")
        a.verify_signature(key,a.b64(claim["signature_b64"]),payload)
    return dict(schema="trg.d88p3.r02.channels/1",scope="d88p3/r02",count=160,
                result_sha256=receipt["result_sha256"],previous_sha256=PRIOR,
                archive_sha256=receipt["archive_sha256"],cleanup_sha256=receipt["cleanup_sha256"],
                list_sha256=sha(raw),list_bytes=len(raw),objects=sorted(evidence,key=lambda x:x["name"]))

def prepare(read,cm_bytes,expected,prior=PRIOR):
    return inspect(cm_bytes,owned(read,expected,prior))

def backup(read,put,cm_bytes,expected,prior=PRIOR):
    receipt=prepare(read,cm_bytes,expected,prior)
    body=pack(receipt)
    for key,buf in (("configmaps.json",cm_bytes),("receipt.json",body)):
        for replica in range(2):put(replica,STORE+key,buf)
        check(a.copies(read,STORE,key)==buf,"backup_readback")
    return sha(body)

def deletes(evidence,live):
    check(len(evidence)==len(NAMES) and {x["name"] for x in evidence}==NAMES and set(live)<=NAMES,"scope")
    tasks=[]
    for item in evidence:
        name=item["name"]
        if name not in live:continue
        obj=live[name]
        m=obj["metadata"]
        check(COMMAND.fullmatch(name) and m["name"]==name and m["namespace"]==NS and
              m["uid"]==item["uid"] and m["resourceVersion"]==item["rv"] and sha(pack(obj))==item["sha256"],"drift")
        tasks.append((BASE+"/"+name,pack(dict(apiVersion="v1",kind="DeleteOptions",
                     preconditions=dict(uid=item["uid"],resourceVersion=item["rv"])))))
    return tasks

def commands(read,cm_bytes,expected,prior,receipt_pin):
    check(a.HEX.fullmatch(receipt_pin),"receipt_pin")
    snapshot=a.copies(read,STORE,"configmaps.json")
    body=a.copies(read,STORE,"receipt.json")
    check(sha(body)==receipt_pin,"receipt_pin")
    verified=prepare(read,snapshot,expected,prior)
    check(pack(verified)==body,"snapshot_receipt")
    return deletes(verified["objects"],parse(cm_bytes))

def api():
    sa=Path("/var/run/secrets/kubernetes.io/serviceaccount")
    check((sa/"namespace").read_text().strip()=="trg-q1","collector_scope")
    ctx=ssl.create_default_context(cafile=str(sa/"ca.crt"))
    selector="trg31.io/manager=controller31,trg31.io/target in ("+",".join(TARGETS)+")"
    listing=BASE+"?labelSelector="+quote(selector,safe="")
    def request(path=listing,body=None):
        check((body is None and path==listing) or (body and path.startswith(BASE+"/") and
              COMMAND.fullmatch(path[len(BASE)+1:])),"request_scope")
        conn=http.client.HTTPSConnection("kubernetes.default.svc",443,context=ctx,timeout=8)
        try:
            head={"Authorization":"Bearer "+(sa/"token").read_text().strip(),
                  "Accept":"application/json","Content-Type":"application/json"}
            conn.request("GET" if body is None else "DELETE",path,headers=head,body=body)
            response=conn.getresponse()
            content=response.read(a.CAP+1)
            check(response.status in ((200,) if body is None else (200,202)) and len(content)<=a.CAP,"api_response")
            return content
        finally:conn.close()
    return request

def main(args):
    check((len(args)==2 and args[0]=="backup") or (len(args)==3 and args[0]=="remove"),"arguments")
    mode,expected=args[:2]
    check(a.HEX.fullmatch(expected),"expected")
    sys.path.insert(0,"/p5")
    import dual
    tenant,stores=dual._config()
    def read(which,rel):
        check(rel.startswith(("d88p3/r01/","d88p3/r02/")) and ".." not in rel,"read_scope")
        return dual._transfer(tenant,stores[which],rel)[1]
    def put(which,rel,payload):
        check(mode=="backup" and rel in (STORE+"configmaps.json",STORE+"receipt.json"),"write_scope")
        dual._transfer(tenant,stores[which],rel,payload)
        check(read(which,rel)==payload,"different_backup")
    request=api()
    if mode=="backup":
        # Permit idempotent recovery from a partial upload without replacing an earlier copy.
        existing=[]
        for i in range(2):
            try:existing.append(read(i,STORE+"configmaps.json"))
            except dual.Fault:pass
        live=request()
        if existing:
            check(all(buf==existing[0] for buf in existing) and parse(existing[0])==parse(live),"previous_copy")
            live=existing[0]
        pin=backup(read,put,live,expected)
        return dict(operation=mode,verified=True,count=160,receipt_sha256=pin)
    tasks=commands(read,request(),expected,PRIOR,args[2])
    for path,body in tasks:request(path,body)
    check(not parse(request()),"remaining")
    return dict(operation=mode,verified=True,count=len(tasks),remaining=0,receipt_sha256=args[2])

if __name__=="__main__":
    try:print(pack(main(sys.argv[1:])).decode())
    except Exception as exc:
        print("REFUSED",str(exc) if isinstance(exc,a.Reject) else type(exc).__name__)
        raise SystemExit(3)
