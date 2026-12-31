"""Verify late grants separately. The fixed 80 s reader and all samples stay intact."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def check_tail(K, entries, files, proofs, start, events):
    need,decode,A=K.check,K.decode,K.A
    doc=decode(files["render.json"])
    need(doc["phase"]=="qualification" and doc["run"] in
         ("nv32h-01-1-h5q","nv32h-01-2-h5q"),"not_qualification")
    cfg=K.config(files,doc) if doc["contrast"]["treatment"]==K.C.TREATMENT else K.L.clock_config(files)[1]
    raw,covered=K.L.controllers(files,cfg)
    need(covered==proofs,"window")
    cutoff=start+80*K.S
    controls=[decode(x) for x in files["control.log"].splitlines() if x.startswith(b"{")]
    full=[x for x in controls if x.get("event") in ("trg31_decision","trg32_journal_commit")]
    n=len(covered)
    need(full[:2*n]==K.lines(raw) and all(e["utc_ns"]<=cutoff for e in full[:2*n:2]),"prefix")
    sample,=[x for x in entries if x["event"] in ("sample","unfiltered") and x["seq"]==160]
    seal,=[x for x in entries if x["event"]=="sealed"]
    need(seal["index"]>sample["index"] and seal["samples"]==161,"seal")
    late=[x for x in entries if x["event"]=="apply" and x["generation"]>n]
    tail={x["generation"]:x for x in late}
    need(len(tail)==len(late) and all(x.get("generation",0)<=n for x in entries
         if x["event"]=="sample"),"sampled_tail")
    last=max(tail,default=n)
    need(last<=len(full)//2,"missing_decision")
    extras=[]
    bank={x["digest"]:x for x in K.lines(files["proof.log"])}
    opening=decode(files["open.json"])
    watch={}
    for x in K.lines(files["anchors.events.jsonl"]):
        if x["type"]=="BOOKMARK":continue
        row=x["object"]
        watch[row["data"]["record"]]=row["metadata"]
    previous=decode(proofs[-1]["record"])
    scope=A.scope_hash(cfg)
    key=Ed25519PublicKey.from_public_bytes(A.b64(cfg["PublicKeyB64"]))
    rvs={x["rv"] for x in full[1:2*n:2]}
    prev=full[2*n-1]
    for i in range(n+1,len(full)//2+1):
        decision,commit=full[2*i-2:2*i]
        text=commit["data"]["record"]
        data=decode(text)
        when=decision["utc_ns"]
        key.verify(A.b64(commit["data"]["signature"]), b"TRG32/decision/v1\n"+scope.encode()+b"\n"+text.encode("ascii"))
        need(decision["event"]=="trg31_decision" and commit["event"]=="trg32_journal_commit" and
             when>cutoff and commit["uid"]==cfg["JournalUID"] and commit["scope_sha256"]==scope and
             commit["record_sha256"]==K.sha(text.encode()) and
             commit["previous_rv"]==prev["rv"] and commit["rv"] and commit["rv"] not in rvs and
             prev["post"][2]<decision["mono_before_ns"]<=decision["mono_after_ns"]<=commit["pre"][0]
             <=commit["pre"][2]<=commit["post"][0]<=commit["post"][2] and
             decision["generation"]==commit["generation"]==data["Generation"]==i and
             decision["state"]==data["State"]==previous["State"]=="TRUSTED" and
             data["Binding"]==previous["Binding"] and data["Action"]=="" and
             data["Version"]>previous["Version"] and
             A.nanos(previous["Issued"])<A.nanos(data["Issued"])<=A.nanos(data["Decided"])<=when and
             commit["post"][1]+K.EPS<min(A.nanos(previous["Expires"]),A.nanos(data["Expires"])),
             "tail_cas")
        rvs.add(commit["rv"])
        prev,previous=commit,data
        # A controller-only entry after the seal has no agent effect. The
        # source and anchor observers need not outlive the sealed application.
        if i>last:continue
        anchor=watch[text]
        need(anchor["uid"]==opening["AnchorUID"] and anchor["namespace"]==cfg["Namespace"] and
             anchor["name"]=="trg31-anchor" and not anchor.get("deletionTimestamp"),"tail_anchor")
        p=bank[data["Digest"]]
        extras.append(dict(commit["data"],journal_uid=commit["uid"],journal_rv=commit["rv"],
            anchor=text,anchor_rv=anchor["resourceVersion"],payload_b64=p["payload_b64"],
            source_signature=p["source_signature"]))
        if i not in tail:continue
        x=tail[i]
        received=x["received_ns"]
        stamp=x["utc_ns"]-x["hi_ns"]+received
        channel=decode(files["generation-%d.json"%i])
        c=channel["channel"]
        need(sample["index"]<x["index"]<seal["index"] and sample["hi_ns"]<received and
             x["hi_ns"]<seal["lo_ns"] and stamp>cutoff+K.EPS and
             stamp+K.EPS>=commit["post"][1] and x["utc_ns"]+K.EPS<A.nanos(data["Expires"]) and
             channel["AnchorUID"]==anchor["uid"] and channel["AnchorRV"]==anchor["resourceVersion"] and
             channel["channelUID"]==opening["channelUID"] and c["operational"]=="applied" and
             c["state"]=="TRUSTED" and c["generation"]==str(i) and c["backend"]==cfg["Backend"] and
             c["image"]==cfg["Image"] and c["workloadUID"]==data["Binding"]["WorkloadUID"] and
             c["assessmentUID"]==data["Binding"]["AssessmentUID"] and
             c["decidedAt"]==data["Decided"] and c["expiresAt"]==data["Expires"],"tail_delivery")
    if extras:
        root=dict(cluster_uid=cfg["ClusterUID"],namespace_uid=cfg["NamespaceUID"],image=cfg["Image"],
                  source_key=cfg["SourceKeyB64"],decision_key=cfg["PublicKeyB64"],backend=cfg["Backend"])
        _,again=K.R.decisions(K.P.consolidate(full[:2*last]),proofs+extras,dict(config=cfg),root,
                              doc["position"],start)
        need(again==events,"changed_events")
    return late,extras

def install(K):
    original=K.V.activate
    if getattr(original,"checked_tail",False):return
    def activate(entries,target,files,proofs,begin,events,enabled):
        late,extras=check_tail(K,entries,files,proofs,begin,events)
        full=original(entries,target,files,proofs+extras,begin,events,enabled)
        if not late:return full
        ignored={x["index"] for x in late}
        window=original([x for x in entries if x["index"] not in ignored],
                        target,files,proofs,begin,events,enabled)
        K.check(window==full,"tail_changed_result")
        return window
    activate.checked_tail=True
    K.V.activate=activate
