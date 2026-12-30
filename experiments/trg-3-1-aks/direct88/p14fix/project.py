"""Projection publique des seules contre-épreuves, depuis audit.verify ou audit.compare."""
import argparse
import csv
import io
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fixlib as f
from fixlib import need, pin

OUT=f.HERE/"resultats.csv"
FIELDS="""unit stratum baseline_raw_sha256 raw_sha256 result_sha256 operator_sha256 image_sha256
status replacement_test strict gaps replacements unbound api_confirm_ns cri_confirm_ns linux_confirm_ns
decision_ns scale_ack_after_decision_ns eviction_calls accepted_evictions first_eviction_after_scale_ns
new_api_uids same_replicaset new_linux_instances restarts_same_uid first_new_linux_after_scale_ns
fence_samples rs_nonzero_samples deploy_lag_samples rs_generation_lag_samples ready_samples
first_ready_after_commit_ns final_ready""".split()


def inputs(path):
    if not path.exists():
        return []
    with path.open(encoding="utf-8-sig",newline="") as src:
        return list(csv.DictReader(src))


def selection():
    rows=inputs(f.HERE.parent/"p14.csv")
    ids=[v["unit"] for v in rows if v["status"]=="failed" and int(v["replacements"])>0]
    need(len(ids)==len(set(ids)),"duplicate-baseline")
    for unit in ids:
        f.baseline(unit)
    return ids


def safe(v):
    if v is None:
        return ""
    return json.dumps(v,separators=(",",":"),allow_nan=False) if isinstance(v,(list,bool)) else str(v)


def project(row):
    x=row.get("after",row)
    need(x["unit"] in selection() and x["stratum"]==f.STRATUM and
         x["baseline_raw_sha256"]==f.baseline(x["unit"]),"parent")
    for key in ["raw_sha256","result_sha256","image_sha256","operator_sha256"]:
        pin(x[key])
    need(x["raw_sha256"]!=x["baseline_raw_sha256"] and x["operator_sha256"]!=f.PRIOR,"historical")
    for k in FIELDS[9:]:
        v=x[k]
        if k in ("strict","final_ready","same_replicaset"):
            need(type(v) is bool or (v is None and k=="same_replicaset"),k)
        elif k in ("api_confirm_ns","cri_confirm_ns","linux_confirm_ns","decision_ns","first_new_linux_after_scale_ns"):
            need((v is None and k!="decision_ns") or (isinstance(v,list) and len(v)==2
                  and all(type(t) is int for t in v) and v[0]<=v[1]),k)
        else:
            need((type(v) is int and v>=0) or (v is None and k in
                ("first_ready_after_commit_ns","first_eviction_after_scale_ns")),k)
    need(x["status"] in {"ok","failed","censored"} and 0<=x["ready_samples"]<=x["fence_samples"]
         and x["fence_samples"]>0 and x["eviction_calls"]>=x["accepted_evictions"],"counts")
    bad=x["status"]=="failed" or x["new_api_uids"] or x["new_linux_instances"] or x["restarts_same_uid"]
    good=x["status"]=="ok" and x["strict"] and x["final_ready"]
    need(x["replacement_test"]==("FAIL" if bad else "PASS" if good else "INCONCLUSIVE"),"verdict")
    return {k:safe(x[k]) for k in FIELDS}


def merge(previous,new):
    rows={}
    for v in previous+[project(x) for x in new]:
        u=v["unit"]
        need(set(v)==set(FIELDS) and rows.setdefault(u,v)==v,"different-result")
        need(v["baseline_raw_sha256"]==f.baseline(u),"lineage")
    need(len({x["raw_sha256"] for x in rows.values()})==len(rows),"duplicate-proof")
    return rows


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--append-verified",action="store_true")
    args=parser.parse_args()
    prior=inputs(OUT)
    new=json.load(sys.stdin) if args.append_verified else []
    need(isinstance(new,list),"array-required")
    rows=merge(prior,new)
    units=selection()
    if args.append_verified and new:
        stream=io.StringIO()
        out=csv.DictWriter(stream,fieldnames=FIELDS,lineterminator="\n")
        out.writeheader()
        out.writerows(rows[k] for k in units if k in rows)
        temp=OUT.with_suffix(".pending")
        with temp.open("xb") as h:
            h.write(stream.getvalue().encode())
        temp.replace(OUT)
    print(json.dumps({"eligible":len(units),"verified":len(rows),
         "pending":[k for k in units if k not in rows]}))


if __name__=="__main__":
    main()

