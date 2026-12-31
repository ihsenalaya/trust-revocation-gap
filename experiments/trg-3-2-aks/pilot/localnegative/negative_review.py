"""Additional metric only, after the unchanged 4-flow and activation checks."""
from collections import Counter

def evaluate(files, target, doc, K):
    need=K.check
    full=files["target.full.log"].splitlines(keepends=True)
    tag=b'{"local_negative":'
    extra=b"".join(x for x in full if x.startswith(tag))
    need(extra==files["local-negative.jsonl"] and
         b"".join(x for x in full if not x.startswith(tag))==files["target.log"],"raw_split")
    active=doc["contrast"]["treatment"]!="no-filter"
    health=[r["row"] for r in target if r["event"]=="http"]
    need(len(health)==320 and [r["seq"] for r in health]==list(range(320)) and
         all(r["flow"]=="target_health" for r in health),"health")
    apps=[a for a in target if a["event"]=="apply"]
    samples=[a for a in target if a["event"]=="sample"]
    if active:
        denied,=[a for a in apps if a["state"]=="REVOKED"]
        restored=next(a for a in apps if a["generation"]>denied["generation"])
        need(restored["state"]=="TRUSTED" and len(samples)==161,"activation")
    else:
        need(not apps and not samples,"unfiltered")
    status=Counter()
    phases={k:Counter() for k in ("before","revoked","after","ambiguous","reference")}
    matched=0
    timed=0
    supported=0
    uncertain=False
    failed=False
    prev=-1
    offsets=[]
    raw=[] if not extra else K.lines(extra)
    for item in raw:
        x=item["local_negative"]
        i=x["seq"]
        need(type(i) is int and prev<i<80 and x["health_seq"]==4*i and
             x["uid"]==target[0]["uid"] and x["boot"]==target[0]["boot"] and
             x["run"]==doc["run"],"scope")
        prev=i
        h=health[4*i]
        outcome=x["status"]
        need(x["health_port"]==h["source_port"] and
             outcome in ("connected","timeout","denied","refused","error"),"outcome")
        status[outcome]+=1
        if outcome=="error":
            uncertain=True
            continue
        a,b,c=(x[k] for k in ("before","issued","after"))
        need(1024<=x["port"]<=65535 and x["port"] not in (8080,x["health_port"]) and
             h["start_mono_ns"]<=x["registered_ns"]<=x["retire_ns"] and
             x["registered_ns"]<=a["lo"]<=a["hi"]<=b["lo"]<=b["hi"]<=c["lo"]<=c["hi"],"order")
        for t in (a,b,c):
            offsets.append((t["utc"]-t["hi"],t["utc"]-t["lo"]))
        offsets.append((h["start_utc_ns"]-h["start_mono_ns"],)*2)
        lag=a["hi"]-h["start_mono_ns"]+h["scheduling_lag_ns"]
        if lag>50_000_000 or c["hi"]-a["lo"]>230_000_000:
            uncertain=True
        if outcome=="timeout" and c["hi"]-a["lo"]<180_000_000:
            uncertain=True
        if not active:
            phase="reference"
        elif c["hi"]<denied["active_lo_ns"]:
            phase="before"
        elif a["lo"]>restored["active_hi_ns"]:
            phase="after"
        elif a["lo"]>denied["active_hi_ns"] and c["hi"]<restored["active_lo_ns"]:
            phase="revoked"
        else:
            phase="ambiguous"
        phases[phase][outcome]+=1
        if phase=="revoked":
            matched+=int(h["status"]=="OK")
            if outcome=="connected":failed=True
            if outcome not in ("timeout","denied") or x["generation"]!=denied["generation"]:
                uncertain=True
            # A complete connect syscall before health end and removal, while
            # the grant is live. This does not claim per-packet attribution.
            overlap=(b["hi"]<min(x["retire_ns"],h["end_mono_ns"]) and
                     x["issued_boot_ns"]<x["deadline_boot_ns"])
            reject=outcome in ("denied","timeout") and h["status"]=="OK" and overlap
            timed+=int(reject)
            left=[s for s in samples if s["hi_ns"]<a["lo"]]
            right=[s for s in samples if s["lo_ns"]>c["hi"]]
            if left and right:
                l,r=left[-1],right[0]
                supported+=int(reject and l["generation"]==r["generation"]==denied["generation"] and
                    r["counts"][1]["Drops"]>l["counts"][1]["Drops"])
        elif phase!="ambiguous" and outcome!="connected":
            if outcome in ("timeout","denied","refused"):failed=True
            else:uncertain=True
    if offsets:
        need(max(hi for lo,hi in offsets)-min(lo for lo,hi in offsets)<=K.EPS,"clock")
    bad=phases["revoked"]["connected"]
    if any(h["status"]!="OK" for h in health):failed=True
    if active and (not phases["before"]["connected"] or not phases["after"]["connected"] or not supported):
        uncertain=True
    if not active and status["connected"]!=80:uncertain=True
    if len(raw)!=80 or phases["ambiguous"]:uncertain=True
    return dict(planned=80,observed=len(raw),outcomes=dict(status),
        by_interval={k:dict(v) for k,v in phases.items() if v},
        health_ok_during_revocation=matched if active else None,
        connections_during_revocation=bad if active else None,
        rejected_with_overlapping_health=timed if active else None,
        overlapping_with_egress_counter_increase=supported if active else None,
        packet_attribution="INCONCLUSIVE",counted=False,
        verdict="FAIL" if failed else "INCONCLUSIVE" if uncertain else "PASS")
