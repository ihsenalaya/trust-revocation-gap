"""Additional descriptive replay of the immutable P2C01 stream, not a new verdict.
Prepend the header of independent.py in Azure (see windows.ps1).
Durations in ns. Never subtract clocks of two different machines.
"""
def windows():
    global STAGE
    opening=decode(read("opening.json"))
    raw=read("result.json")
    r=decode(raw)
    need(opening["revision"]==REVISION and opening["run_id"]==r["run_id"]=="p2c01")
    need('retry_of' not in opening and 'retry_of' not in r and r["in_matrix"] is False)
    need(r["completed"] and r["block"] and r["restore"])
    events=[]
    marks=[]
    for i,rec in enumerate(r["parts"]):
        need(rec["name"]=="part-%03d.json.gz"%i)
        chunk=read(rec["name"])
        need(len(chunk)==rec["bytes"] and sha(chunk)==rec["sha256"])
        data=gzip.GzipFile(fileobj=io.BytesIO(chunk)).read(4194305)
        need(len(data)<4194305)
        page=decode(data)
        need(page["first"]==len(events) and page["marks"][:len(marks)]==marks)
        need(len(page["events"])==rec["records"])
        events+=page["events"]
        marks=page["marks"]
    STAGE="bounds"
    need(len(events)==r["events"] and len(marks)==r["marked"])
    def marked(name):
        return [v["item"] for v in marks if v["label"]==name]
    patch,=marked("block")
    reset,=marked("restore")
    d,f=marked("appraisal")[-2:]
    need(d["decision"]["State"]=="REVOKED" and f["decision"]["State"]=="TRUSTED")
    p,q=patch["events"][4],reset["events"][4]
    need(all(x["verb"]=="PATCH" and x["status"]==200 for x in (p,q)))
    need(p["uid_sha256"]==q["uid_sha256"])
    def cut(x):
        return [x["lo_ns"],x["utc_ns"],x["hi_ns"]]
    need(d["after"][2] <= cut(p["before"])[0] < cut(p["after"])[2] <= f["before"][0])
    need(f["after"][2]<=cut(q["before"])[0])
    def dt(a,z):
        return [z[0]-a[1],z[1]-a[0]]
    def iv(x):
        return [x[0],x[2]]
    decision=[d["before"][0],d["after"][2]]
    grant=[f["before"][0],f["after"][2]]
    policy=[cut(p["before"])[0],cut(p["after"])[2]]
    restore=[cut(q["before"])[0],cut(q["after"])[2]]
    out=dict(sha=sha(raw),time_unit="ns",scope="descriptive",decision_to_patch=dt(decision,policy),
             decision_to_grant=dt(decision,grant),patch_to_restore=dt(policy,restore),
             grant_to_restore=dt(grant,restore),flows={})
    aux=page["aux"]
    ids={a["role"]:a["identity"] for a in aux if a["control"]=="pre"}
    need(all(ids["collector"][k]==ids["client"][k] for k in ("boot","time_ns")))
    idx={}
    for e in events:
        if e["event"] not in ("sample","received","responded","late_response"):continue
        key=e["number"],e["event"]
        need(key not in idx)
        idx[key]=e
    STAGE="sessions"
    for rank,name in enumerate(("in_new","in_keep","out_new","out_keep","win_new","win_keep","wout_new","wout_keep"),1):
        tx="client" if "in_" in name else ("witness" if name.startswith("w") else "target")
        rx=("witness" if name.startswith("w") else "target") if tx=="client" else "client"
        src_local=tx=="client"
        lo,hi=(0,2) if src_local else (1,1)
        p0,p1=cut(p["before"])[lo],cut(p["after"])[hi]
        q0,q1=cut(q["before"])[lo],cut(q["after"])[hi]
        rows=[idx[n,"sample"] for n in range(rank,3041,8)]
        need(len(rows)==380)
        for i,s in enumerate(rows):
            num=s["number"]
            need(s["flow"]==name and s["tick"]==i and s["role"]==tx)
            need(s["uid_sha256"]==ids[tx]["uid"] and s["peer_uid_sha256"]==ids[rx]["uid"])
            for k,role in (("received",rx),("responded",rx),("late_response",tx)):
                ev=idx.get((num,k))
                if ev:
                    need(ev["role"]==role and ev["uid_sha256"]==ids[role]["uid"] and ev["nonce"]==s["nonce"])
                    need(ev["flow"]==name and ev["conn"]==s["conn"])
            if s["status"]=="ok":need((num,"received") in idx and (num,"responded") in idx)
        def between(left,right):
            return [x for x in rows if x["start"][lo]>left and x["end"][hi]<right]
        def ok(group):
            return [x for x in group if x["status"]=="ok"]
        dg=between(d["after"][hi],f["before"][lo])
        pg=between(p1,f["before"][lo])
        active=between(p1,q0)
        clean=between(q1,q1+15000000000)
        before=[x for x in ok(rows) if x["received"][hi]<f["before"][lo]]
        gap=between(d["after"][hi],p0)
        overlap=[x for x in ok(rows) if x["start"][lo]<=p1 and x["received"][hi]>=p0]
        stat=dict(local_sender=src_local,grant_window_n=len(dg),grant_window_ok=len(ok(dg)),
                  before_patch_n=len(gap),before_patch_ok=len(ok(gap)),overlap_patch_ok=len(overlap),
                  patch_to_grant_n=len(pg),patch_to_grant_ok=len(ok(pg)),patch_to_restore_n=len(active),
                  sent=sum(x.get("sent") is not None for x in active),
                  timeout_phase=dict(collections.Counter(x["phase"] for x in active if x["status"]=="timeout")),
                  peer_clock="local" if not src_local else "utc_descriptive",
                  tx_clock="local" if src_local else "utc_descriptive")
        def receive_window(key):
            j,k=(0,2) if (rx if key=="received" else tx)=="client" else (1,1)
            hist=collections.Counter()
            for s in active:
                ev=idx.get((s["number"],key))
                if not ev:
                    hist["not_seen"]+=1
                    continue
                a=ev["received"]
                if a[k]<cut(q["before"])[j]:hist["before_restore"]+=1
                elif a[j]>cut(q["after"])[k]:hist["after_restore"]+=1
                else:hist["at_restore"]+=1
            return dict(hist)
        stat.update(server_receipt=receive_window("received"),async_reply=receive_window("late_response"))
        if before:
            last=max(before,key=lambda z:z["received"][hi])
            stat["last_reply_number"]=last["number"]
            if src_local:
                stat["last_reply_d"]=dt(decision,iv(last["received"]))
                stat["last_reply_p"]=dt(policy,iv(last["received"]))
        if src_local:
            recovered=next((x for x in ok(clean)),None)
            if recovered:stat["first_recovered_from_restore"]=dt(restore,iv(recovered["received"]))
            seq=next((clean[i:i+5] for i in range(len(clean)-4) if len(ok(clean[i:i+5]))==5
                      and clean[i+4]["tick"]-clean[i]["tick"]==4),None)
            if seq:stat["recovery_confirmed_from_restore"]=dt(restore,iv(seq[-1]["received"]))
        out["flows"][name]=stat
    return out

try:
    BLOB=msi("https://storage.azure.com/")
    print("Q1REVIEW",json.dumps(windows(),sort_keys=True,separators=(',',':')))
except Exception as exc:
    import traceback
    print("Q1ERROR",STAGE,type(exc).__name__,traceback.extract_tb(exc.__traceback__)[-1].lineno)
    raise RuntimeError(STAGE) from None
