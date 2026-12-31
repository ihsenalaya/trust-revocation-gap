# Appended to the existing independent reader after its original validations.
def phase_f(h,files,ctx):
    slots=list(h.SLOTS)
    need(len(slots)==12 and slots[4:8]==["medium-"+str(i) for i in range(1,5)],"slots")
    first={}
    for x in h.lines(files["multi_log"]):
        if x["event"]=="trg31_multi_dispatch":
            first.setdefault(x["slot"],x)
    need(set(first)==set(range(12)),"first_dispatch")
    base=first[0]["due_ns"]
    due=[first[i]["due_ns"]-base for i in range(12)]
    need(due==[0,0,0,0,0,1710000000,3420000000,5130000000,0,0,0,0],"phase_mismatch")
    need(all(x["attempt"]==1 and h.uint(x["wait_ns"]) for x in first.values()),"unexpected_initial_retry")
    # Capture actual costs and shifts separately. Nominal eligibility and release are different.
    offsets=[n+first[i]["wait_ns"] for i,n in enumerate(due)]
    medium=[h.multi_clock(first[i]["clock"]) for i in range(4,8)]
    return dict(medium_release_ns=due[4:8],medium_dispatch_ns=offsets[4:8],
                first_dispatch_latest_ns=max(offsets),
                origin_minus_last_medium_dispatch_ns=[ctx["origin"]-max(t[i] for t in medium) for i in (1,0)])
