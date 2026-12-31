"""Inserted before Trial in the disposable collector only."""
def fresh_arm(t):
    # Mark exactly one eligible GET, after the whole 5 s control. The renewal
    # timer will never issue another proof. Do not select among old signatures.
    d=t.data
    with t.lock:
        if "armed" not in d:
            d["armed"]=stamp()
            d["grant_reads"]=[]
            return False
    need(now()-d["armed"][0]<6*S,"grant-window")
    if "selected" not in d:
        return False
    e=d["commits32"][-1][1]
    g=json.loads(e["data"]["record"])
    if g["Digest"]!=d["selected"]:
        return False
    reads=snapshot32(t)
    d["grant_reads"].append(reads)
    need(len(d["grant_reads"])<=12 and g["State"]=="TRUSTED" and
         reads[0]["data"]==reads[3]["data"]==e["data"] and
         reads[0]["rv"]==reads[3]["rv"]==e["rv"],"grant-journal")
    x=reads[2]["data"]
    return (reads[1]["data"]=={"record":e["data"]["record"]} and
            x["state"]=="TRUSTED" and x["generation"]==str(e["generation"]) and x["operational"]=="applied")


def fresh_confirm(t,run):
    event=t.data["commits32"][-1][1]
    x=json.loads(event["data"]["record"])
    rows=run["withdrawal"]=snapshot32(t)
    first,anchor,ch,last=rows
    channel=ch["data"]
    need(event["uid"]==first["uid"]==last["uid"]==t.data["scope32"]["JournalUID"] and
         first["rv"]==last["rv"]==event["rv"] and first["data"]==last["data"]==event["data"] and
         x["State"]==channel["state"]=="REVOKED" and x["Action"]=="evict" and
         x["Digest"]==t.data["signed"][-1][2]["payload_sha256"] and
         anchor["data"]=={"record":event["data"]["record"]} and
         channel["generation"]==str(x["Generation"]) and channel["operational"] in ("failed","applied"),
         "no-persisted-revocation")
    key=t.restart_args[0].public_key()
    key.verify(base64.b64decode(first["data"]["signature"],validate=True),
               b"TRG32/decision/v1\n"+t.scope.encode()+b"\n"+first["data"]["record"].encode())


def fresh_sample(t):
    run=t.data["restart32"]
    with t.lock:
        if not run["requests"] or "end" not in run["requests"][0]:
            return
    if now()-run["requests"][0]["end"]["after"][2]<2*S:
        return
    if not run["snapshots"] or now()-run["snapshots"][-1]["journal_after"]["after"][2]>=3*S:
        restart_snapshot(t)


def fresh_launch(t):
    need("restart32" not in t.data,"already-started")
    run=t.data["restart32"]=dict(start=stamp(),requests=[],events=[],stale=[],errors=[],snapshots=[],
                                 first_stop={},second_stop={},instrument={})
    try:
