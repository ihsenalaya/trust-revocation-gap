"""Produce public paired tables from the private-replay exports only."""
import argparse
import csv
import json
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
P14=("p1-long-01","p1-long-02","p1-long-04","p4-b01-default","p4-b05-sigterm",
     "p1-long-05","p1-long-06","p1-long-07","p4-b11-grace0")
P3={13:"p3-01-80-4",15:"p3-01-80-1",17:"p3-02-80-1",20:"p3-02-80-2"}


def need(x,message):
    if not x:
        raise ValueError(message)


def table(file):
    with file.open(encoding="utf-8-sig",newline="") as handle:
        rows=list(csv.DictReader(handle,strict=True))
    t={x["unit"]:x for x in rows}
    need(len(t)==len(rows),"duplicate unit")
    return t


def obj(path):
    def names(pairs):
        x=dict(pairs)
        need(len(x)==len(pairs),"duplicate JSON key")
        return x
    return json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=names)


def link(prior,row,seen):
    for k in ("raw_sha256","result_sha256"):
        need(re.fullmatch("[0-9a-f]{64}",row[k]) and row[k] not in seen and row[k]!=prior[k],"hash")
        seen.add(row[k])


def p14(base):
    old=table(base/"p14.csv")
    middle=table(base/"p14fix/resultats.csv")
    seen=set()
    for i,unit in enumerate(P14):
        path=HERE/("p14-"+unit+".json")
        if not path.exists():
            continue
        x=obj(path)
        v=old[unit]
        need(x["unit"]==unit and x["baseline_raw_sha256"]==v["raw_sha256"] and
             v["status"]=="failed" and int(v["replacements"])>0,"P14 baseline")
        prior=middle.get(unit)
        if i<5:
            need(prior and prior["baseline_raw_sha256"]==v["raw_sha256"],"P14Fix")
        else:
            need(prior is None,"unknown intermediary")
        link(v,x,seen)
        need(x["commits_verified"] and x["strict"] and x["status"] in ("ok","failed","censored"),"journal")
        if x["replacement_test"]=="PASS":
            need(not any(x[k] for k in ("new_api_uids","new_linux_instances","restarts_same_uid","replacements",
                 "unbound")) and x["final_ready"] and x["linux_confirm_ns"],"unproven absence")
        bounds=x["linux_confirm_ns"] or [None,None]
        yield dict(unit=unit,group="independent" if i==8 else "specified_eight",
            baseline_replacements=int(v["replacements"]),p14fix_replacements=prior["replacements"] if prior else None,
            replacements_32=x["replacements"],new_uids_32=x["new_api_uids"],new_linux_32=x["new_linux_instances"],
            rs_ack=x["final_ready"],linux_lo_ns=bounds[0],linux_hi_ns=bounds[1],
            operational=x["operational"],commits_verified=x["commits_verified"],
            replacement_test=x["replacement_test"],raw_31=v["raw_sha256"],raw_32=x["raw_sha256"])


def p3(base):
    old=table(base/"p3.csv")
    originals=obj(HERE/"comparateurs-p3.json")
    earlier={r["unit"]:r for r in originals}
    need(len(originals)==4 and set(earlier)==set(P3.values()),"prior")
    seen=set()
    for rank,unit in P3.items():
        path=HERE/("p3-r%d.json"%rank)
        if not path.exists():
            continue
        x=obj(path)
        v=earlier[unit]
        need(v["raw_sha256"]==old[unit]["raw_sha256"] and x["unit"]==unit and
             x["valid_at_barrier"]==x["size"]==80 and x["workers"]==v["workers"],"P3 lineage")
        link(v,x,seen)
        if x["both_by_60_proven"]:
            need(x["by_horizon"]["60"]==x["channel_confirmed_by_60"]==x["channel_unchanged_to_end"]==
                 x["final_channel_applied"]==80 and x["early_read_end_ns"]+x["clock_allowance_ns"]<=60*10**9
                 and x["stable"],"unproven deadline")
        out=dict(unit=unit,workers=x["workers"],targets=x["size"],valid_at_barrier=x["valid_at_barrier"],
            api_60=x["by_horizon"]["60"],channel_early=x["early_channel_applied"],
            early_read_end_ns=x["early_read_end_ns"],channel_60_proven=x["channel_confirmed_by_60"],
            final_read_end_ns=x["channel_read_end_ns"],unchanged=x["channel_unchanged_to_end"],
            criterion=x["both_by_60_proven"],http201=x["initial_201"],confirmed201=x["initial_201_confirmed"],
            http409=x["initial_409"],applied409=x["initial_409_applied_at_end"],
            unresolved_calls=x["unresolved_conflict_calls"])
        for k in ("final_channel_applied","convergence_ns","cpu_seconds","peak_rss","transport_requests","queue_median_ns"):
            out[k+"_31"]=v[k]
            out[k+"_32"]=x[k]
            out[k+"_delta"]=None if None in (v[k],x[k]) else round(x[k]-v[k],6)
        out.update(raw_31=v["raw_sha256"],raw_32=x["raw_sha256"])
        yield out


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("series",choices=("p14","p3"))
    cli.add_argument("direct88",type=Path)
    cli.add_argument("--full",action="store_true")
    args=cli.parse_args()
    rows=list((p14 if args.series=="p14" else p3)(args.direct88))
    total=len(P14 if args.series=="p14" else P3)
    if not rows or args.full and len(rows)!=total:
        raise SystemExit(2)
    writer=csv.DictWriter(sys.stdout,fieldnames=list(rows[0]),lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
