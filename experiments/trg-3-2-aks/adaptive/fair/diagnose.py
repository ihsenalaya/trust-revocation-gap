"""Verify E07 phase against a private trace projection. Emit class aggregates only."""
from pathlib import Path
import argparse,hashlib,json,sys
from statistics import mean

def check(ok,why):
    if not ok:raise ValueError(why)

def stamp(row,side):
    value=row[side]["mono_ns"]
    check(type(value) is int and value>0,"timestamp")
    return value

def trace(h,report,raw):
    a,=report["arms"]
    check(report["block"]=="h07" and report["source_pair"]==h.QUEUE[6]["pair_id"]=="p5v3-120-27"
          and report["copies"]==2 and report["pre_count"]==481 and report["contract"]=="adaptive32e-hg-v1"
          and report["clock_span_ns"]<=5000000 and a["arm"]=="A88E" and a["verified"] and a["same_process"]
          and a["operator_sha256"]=="cfc9b9459ccb363059417323f6e77e9f68cbaf6ba59dac8673a7ba84d72e3f15","source")
    stream=[h.decode(x) for x in raw.splitlines() if x.strip()]
    q=[x for x in stream if "method" in x]
    p=[x for x in stream if "name" in x]
    check(len(q)+len(p)==len(stream) and all([x['seq'] for x in rows]==list(range(1,len(rows)+1))
          for rows in [p,q]),"sequence")
    check(all(x["status"]=="OK" and stamp(x,"start")<=stamp(x,"end") for x in stream),"timing")
    check(all(x['method'] in ('GET','POST') and x["http_code"]==200 for x in q),"response")
    check(sum(x['method']=='GET' for x in q)==a["overhead"]["trace_get"]==168
          and sum(x['method']=='POST' for x in q)==sum(x["name"]=="revoke" for x in p)==12,"coverage")
    used=set()
    out={k:[] for k in ("High","Medium","Low")}
    for label,ref in zip(h.SLOTS,h.PAIRS):
        level=h.SLOTS[label]
        messages=[x for x in q if x["subject"].endswith("@sha256:"+ref[0])]
        post,=[x for x in messages if x["method"]=="POST"]
        outer,=[x for x in p if x['name']=='revoke' and
            stamp(x,'start')<=stamp(post,'start')<=stamp(post,'end')<=stamp(x,'end')]
        check(outer['seq'] not in used and len({x["subject"] for x in messages})==1,"unique")
        used.add(outer['seq'])
        reads=[x for x in messages if x['method']=='GET']
        left,right=stamp(outer,"start"),stamp(outer,"end")
        before=[x for x in reads if stamp(x,'end')<=left]
        after=[x for x in reads if stamp(x,'start')>=right]
        check(before and after and len(before)+len(after)==len(reads),"ambiguous_get")
        old=max(stamp(x,'end') for x in before)
        new=min(stamp(x,'start') for x in after)
        event=a["events"][label]
        check(event["rv_equal"] and event["get_v2"] and event["put_ns"] and event["api_ns"],"status_link")
        put=event["put_ns"][0]-(new-right)
        check(0<=put<=event["api_ns"][1]-(new-left),"order")
        out[level].append(dict(previous_to_revoke_ns=left-old,until_next_low_ns=new-right,
            until_next_high_ns=new-left,gap_ns=new-old,get_to_put_ns=put))
    return {level:{k:dict(n=len(rows),min=min(d[k] for d in rows),max=max(d[k] for d in rows),
             avg=mean(d[k] for d in rows)) for k in rows[0]} for level,rows in out.items()}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--reader",type=Path,required=True,help="local directory from prepare.py")
    p.add_argument("--e07",type=Path,required=True)
    p.add_argument("--timing",type=Path,required=True)
    args=p.parse_args()
    sys.path.insert(0,str(args.reader.resolve()))
    import review
    h=review.reader()
    print(json.dumps(trace(h,h.decode(args.e07.read_bytes()),args.timing.read_bytes()),sort_keys=True))
