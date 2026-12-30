"""Additional proof of a deadline and of agreement with the later sample."""
import limit
S=10**9
MARGIN=5_000_000


def assess(out, rows, utc):
    marks=[x for x in rows if x["kind"]=="deadline32"]
    if len(marks)!=1:
        raise ValueError("one deadline sample required")
    middle=marks[0]
    start,final=[x for x in rows if x["kind"]=="channels"]
    gate,=[x for x in rows if x["kind"]=="barrier"]
    names={x["data"]["name"]:utc(x["data"]["signed"]["statement"]["issued_at"])
           for x in rows if x["kind"]=="revoke"}
    if not (len(names)==out["size"] and set(start["data"])==set(final["data"])==set(middle["data"])==set(names)
            and start["seq"]<gate["seq"]<middle["seq"]<final["seq"]
            and gate["end"][2]+58_500_000_000<=middle["start"][0]<=middle["end"][2]<final["start"][0]
            and max(names.values()) < middle["start"][1]<=middle["end"][1]<final["start"][1]):
        raise ValueError("order, time or target")
    applied=set()
    stable=set()
    revisions=set()
    for n in names:
        key="trg31-decision-"+n
        group={key,"trg31-anchor-"+n}
        if set(middle["data"][n])!=group:
            raise ValueError("wrong resources")
        for k in group:
            prior,item,last=(z["data"][n][k] for z in (start,middle,final))
            if not (item["rv"] and item["uid"] and prior["uid"]==item["uid"]==last["uid"]
                    and item["list_rv"] and middle["start"][0]<=item["at"][0]<=item["at"][2]<=middle["end"][2]):
                raise ValueError("identity or interval")
            revisions.add(item["list_rv"])
        prior,live,last=(z["data"][n][key]["data"] for z in (start,middle,final))
        for field in ("assessmentUID","workloadUID","backend","image"):
            if not prior[field] or not prior[field]==live[field]==last[field]:
                raise ValueError("binding")
        if live["state"]=="REVOKED" and live["operational"]=="applied":
            if not live["generation"] or int(live["generation"])<=int(prior["generation"]):
                raise ValueError("stale")
            applied.add(n)
            if live==last and middle["data"][n][key]["rv"]==final["data"][n][key]["rv"]:
                stable.add(n)
    if len(revisions)!=1:
        raise ValueError("mixed LIST")
    t=min(names.values())
    end=middle["end"][1]
    bounded=sum(end-names[n]+MARGIN<=60*S for n in applied)
    proof=(out["convergence_complete"] and out["convergence_ns"] is not None
           and out["convergence_ns"]+MARGIN<=60*S and end-t+MARGIN<=60*S
           and len(stable)==bounded==len(names))
    out.update(early_read_start_ns=middle["start"][1]-t,early_read_end_ns=end-t,
               early_channel_applied=len(applied),channel_unchanged_to_end=len(stable),
               channel_confirmed_by_60=bounded,both_by_60_proven=proof)
    return out


def timing(reader,left,right,unit,attempt=1):
    out=limit.timing(reader,left,right,unit,attempt)
    rank=out["rank"]
    prefix=reader.tag(rank,attempt)
    def read(index,path):
        if not path.startswith(prefix):
            raise ValueError("prefix")
        return (left,right)[index][path[len(prefix):]]
    files=reader._backup(read,rank,attempt,out["result_sha256"])[5]
    return assess(out,reader.lines(files,"samples.jsonl"),reader.utc)
