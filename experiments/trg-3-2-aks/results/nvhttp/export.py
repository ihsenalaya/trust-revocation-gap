"""Reproduce the two aggregate rows from two independently backed-up arms."""
import argparse
import base64
import csv
import io
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/"neuvector"/"live"))
import pair as P
from pair import L,check,decode,sha

FIELDS="""pair order arm placement stimulus verdict attribution baseline_ok decision_after_signal_ns
post_decision_n post_decision_ok loss_before_decision last_ok_lo_ns last_ok_hi_ns
stable_start_lo_ns stable_start_hi_ns confirmed_lo_ns confirmed_hi_ns stable_censored
returns_after_confirmation restored recovery_lo_ns recovery_hi_ns filter_observations
nv_dispatch_ns nv_observed_ns engine_cpu_ns engine_peak_rss_bytes adapter_cpu_ns
adapter_peak_rss_bytes total_cpu_ns peak_sum_rss_bytes raw_sha256 projection_sha256""".split()

def project(doc,row):
    files=L.archive(base64.b64decode(doc["left"],validate=True),doc["sha256"],doc["run"])
    case,_=L.clock_config(files)
    start=decode(files["start.json"])
    _,scope=L.check_processes(files,start,row["arm"])
    for role,unit in (("control","decision"),("target","agent")):
        if unit=="agent" and row["arm"]!="TRG32":continue
        cid=decode(files[role+".start.json"])["container"]["containerID"]
        check({s["container_sha256"] for s in scope.values() if s["unit"]==unit}=={sha(cid.encode())},"scope")
    clocks,_=L.clock_logs(files,doc["run"])
    beams,_,_,_=L.derive_http(files,case,clocks)
    out={key:row[key] for key in FIELDS}
    for unit in ("decision","agent","controller","enforcer","adapter"):
        entries=[x["container_sha256"] for x in scope.values() if x["unit"]==unit]
        out[unit+"_processes"]=len(entries) if entries else None
        out[unit+"_containers"]=len(set(entries)) if entries else None
    for flow in ("target","target_health","witness","witness_health"):
        probes=sorted((x for x in beams if x["flow"]==flow),key=lambda x:x["seq"])
        if flow.endswith("_health"):
            check(all(x["source_ip"]==x["dest_ip"]=="127.0.0.1" for x in probes),"loopback")
        for label,batch in (("before",probes[:20]),("during",probes[20:260]),("after",probes[260:])):
            key=flow+"_"+label
            n,ok=len(batch),sum(x["status"]=="OK" for x in batch)
            check((n,ok)==(row[key+"_n"],row[key+"_ok"]),"count")
            out[key+"_n"],out[key+"_ok"]=n,ok
        out[flow+"_connect_timeout"]=sum(x["status"]=="TIMEOUT" and x["step"]=="connect" for x in probes)
    return out

def export(arms,aks):
    result=P.replay(dict(arms=arms),aks)
    phase=result["phase"]
    a,b=result["arms"]
    check(phase in ("qualification","comparison") and a["pair"]==b["pair"] and
          1<=a["pair"]<=8 and (a["order"],b["order"])==(1,2) and
          {a["arm"],b["arm"]}=={"NeuVector","TRG32"},"pair")
    rows=[dict(phase=phase,counted=result["count_towards_pairs"],plan_sha256=result["plan_sha256"],
               **project(doc,row)) for doc,row in zip(arms,(a,b))]
    text=io.StringIO()
    writer=csv.DictWriter(text,fieldnames=list(rows[0]),lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return "%s-%02d.csv"%(phase,a["pair"]),text.getvalue().encode()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--aks",required=True,type=Path)
    p.add_argument("arms",nargs=2,type=Path)
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--check",action="store_true")
    mode.add_argument("--write",action="store_true")
    args=p.parse_args()
    try:
        name,data=export([decode(p.read_bytes()) for p in args.arms],args.aks)
        digest=(sha(data)+"  "+name+"\n").encode()
        outputs=[(HERE/name,data),(HERE/(name+".sha256"),digest)]
        if args.check:
            check(all(path.read_bytes()==body for path,body in outputs),"drift")
        elif args.write:
            check(not any(path.exists() for path,_ in outputs),"exists")
            for path,body in outputs:
                with path.open("xb") as f:f.write(body)
        else:sys.stdout.buffer.write(data)
    except Exception as exc:
        print("Export refusé — "+type(exc).__name__,file=sys.stderr)
        return 3
    return 0

if __name__=="__main__":sys.exit(main())
