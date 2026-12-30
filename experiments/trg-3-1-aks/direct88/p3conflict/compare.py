"""Cross-check only the three published summaries. No access to either store."""
import csv
import hashlib
import io
import json
import sys
from decimal import Decimal as D
from pathlib import Path

HERE=Path(__file__).resolve().parent
UNIT="p3-01-80-2"
OUT=HERE/"comparison.csv"

def check(valid):
    if not valid:raise ValueError("inconsistent_80_2_receipts")

def read(path,pin):
    body=(HERE/path).read_bytes().replace(b"\r\n",b"\n")
    check(hashlib.sha256(body).hexdigest()==pin)
    return json.loads(body,parse_float=D)

def validate(r,events,count):
    check((r["unit"],r["size"],r["workers"])==(UNIT,80,2))
    check(r["status"]=="ok" and r["scientific_replay"] is True and r["stable"] is True)
    check(r["valid_at_barrier"]==r["pre_snapshot_applied_unexpired_at_barrier"]==80)
    check(r["min_margin_ns"]>505000000 and r["min_commit_margin_ns"]>5000000 and r["preparation_io_limit"]==6)
    check(0<=r["first_ns"]<=r["convergence_ns"]<=60*10**9+r["trigger_spread_ns"])
    by=[r["by_horizon"][h] for h in ("5","10","30","60")]
    check(0<=min(by) and sorted(by)==by and by[-1]==80)
    cells={(x["http"],x["operational"]):x[count] for x in events}
    check(len(cells)==len(events) and all(x["state"]=="REVOKED" and x[count]>0 for x in events))
    check(all(k in (201,404,409) and s in ("applied","failed") for k,s in cells))
    check(sum(cells.values())==80 and sum(v for (_,s),v in cells.items() if s=="applied")==r["final_channel_applied"])
    return {str(k):sum(v for (code,_),v in cells.items() if k==code) for k in (201,404,409)},cells[409,"applied"]

def table():
    a=read("../p3fix/"+UNIT+".json","70db8fd7747dee5099e0c82c7710dd381ba3783a1b99e5fb98d2b67486b529fe")
    b=read(UNIT+".json","0dd9ea105797343ce39babf8a5916fb2d04f3ff789d51e93c00098ea56a8ea46")
    channels=read("../p3fix/channels.json","6a9ccd2de2fa87e7c407600e78d33b1a5f24667d7a42f419f1f8f9f678a8c4f9")
    original,=[x for x in channels if x["unit"]==UNIT]
    check(original["raw_sha256"]==a["raw_sha256"] and original["last_observation_only"] is True and original["size"]==80)
    check(a["raw_sha256"]!=b["raw_sha256"] and a["result_sha256"]!=b["result_sha256"])
    old,old_ok=validate(a,original["events"],"n")
    new,new_ok=validate(b,b["final_channel_by_initial_request"],"count")
    check(b["targets_with_post"]==b["dispatch_pods"]==80 and b["targets_without_post"]==0)
    check(b["targets_reconciled_with_multiple_post_groups"]==b["post_retries"]==0 and b["eviction_http"]==new)
    check(new["409"]==b["conflicting_targets"]==b["resolved_conflict_calls"]+b["unresolved_conflict_calls"])
    check(b["fences"]==new["409"] and b["direct_404"]==b["direct_gets"]==new["409"]+new["404"])
    check(b["conflict_unresolved_targets"]==b["unresolved_conflict_calls"]==b["applied_at_end_with_unresolved"]==0)
    buf=io.StringIO()
    write=csv.writer(buf,lineterminator="\n").writerow
    write(["indicateur","unite","dd2f","dd2k","delta_dd2k_moins_dd2f"])
    def row(key,unit,x,y,scale=1,precision=0):
        def fmt(n):return format(D(n)/scale,"."+str(precision)+"f")
        write([key,unit,fmt(x),fmt(y),fmt(D(y)-D(x))])
    for key in ("valid_at_barrier","final_channel_applied"):
        row(key,"cibles",a[key],b[key])
    for h in ("5","10","30","60"):
        row("confirmed_"+h+"s","cibles",a["by_horizon"][h],b["by_horizon"][h])
    for k in ("201","404","409"):row("eviction_post_"+k,"POST",old[k],new[k])
    row("final_applied_after_409","cibles",old_ok,new_ok)
    row("final_failed_after_409","cibles",old["409"]-old_ok,new["409"]-new_ok)
    for k in ("trigger_spread","first","convergence","queue_median","queue_max","min_margin","min_commit_margin","refresh","pause"):
        row(k,"s",a[k+"_ns"],b[k+"_ns"],10**9,10 if k=="queue_median" else 9)
    for k in ("cpu_seconds","preparation_cpu_seconds"):row(k,"s CPU",a[k],b[k],1,2)
    row("peak_rss","octets",a["peak_rss"],b["peak_rss"])
    row("preparation_api_calls","requetes",a["preparation_api_calls"],b["preparation_api_calls"])
    row("api_gaps_per_wave","intervalles",a["api_gaps_per_wave"],b["api_gaps_per_wave"])
    for k in ("direct_gets","direct_404","fences","post_retries","dispatch_retries_scheduled","resolved_conflict_calls",
              "unresolved_conflict_calls","observed_replacements_on_recheck"):
        check(type(b[k]) is int and b[k]>=0)
        write([k,"nombre","NA",b[k],"NA"])
    for key in ("result_sha256","raw_sha256"):write([key,"SHA-256",a[key],b[key],"NA"])
    return buf.getvalue().encode("utf-8")

if __name__=="__main__":
    data=table()
    if sys.argv[1:]==["--write"]:
        with OUT.open("xb") as f:f.write(data)
    elif len(sys.argv)!=1:raise SystemExit("usage: compare.py [--write]")
    check(OUT.read_bytes().replace(b"\r\n",b"\n")==data)
    print("P3 80/2 dd2f dd2k OK, additional_primary_units=0")
