"""Non-pooled comparison of audited summaries only. Does not grant coverage."""
import argparse, csv, io, json, math, re, sys
from pathlib import Path

TARGET={"p3-01-40-1":(40,1),"p3-01-80-2":(80,2)}

def check(yes):
    if not yes:raise ValueError("unverified_or_malformed_summary")

def parse(raw):
    if raw.lstrip().startswith(("[","{")):
        x=json.loads(raw)
        return x if type(x)==list else [x]
    return list(csv.DictReader(io.StringIO(raw)))

def number(v,nullable=False):
    if v in ("",None) and nullable:return None
    check(type(v)!=bool)
    y=float(v)
    check(math.isfinite(y) and y>=0)
    return y

def integer(v):
    check(type(v)!=bool and str(int(v))==str(v) and int(v)>=0)
    return int(v)

def load(rows,corrected):
    out={}
    for x in rows:
        unit=x["unit"]
        if unit not in TARGET:continue
        check(unit not in out and (integer(x["size"]),integer(x["workers"]))==TARGET[unit])
        size=TARGET[unit][0]
        check(x["status"] in ("ok","censored"))
        for k in ("raw_sha256","result_sha256"):
            check(re.fullmatch("[a-f0-9]{64}",x[k]))
        if "scientific_replay" in x:check(x["scientific_replay"] in (True,"True","true"))
        h=x["by_horizon"]
        if type(h)==str:h=json.loads(h)
        counts=[integer(h[str(n)]) for n in (5,10,30,60)]
        check(counts==sorted(counts) and counts[-1]<=size)
        if x["status"]=="ok":check(counts[-1]==size and x["stable"] in (True,"True","true"))
        shown=integer(x["pre_snapshot_applied_unexpired_at_barrier"])
        check(shown<=size)
        t=number(x["convergence_ns"],True)
        check(t is not None or x["status"]=="censored")
        y=dict(outcome=x["status"],by_horizon=counts,applied_unexpired_snapshot=shown,
               convergence_s=t/1e9 if t is not None else None,
               first_ns=number(x["first_ns"],True),trigger_spread_ns=number(x["trigger_spread_ns"]),
               operator_cpu_s=number(x["cpu_seconds"]),operator_peak_rss_bytes=number(x["peak_rss"]),
               queue_median_ns=number(x["queue_median_ns"],True),queue_max_ns=number(x["queue_max_ns"],True),
               observation_gaps=integer(x["api_gaps_per_wave"]),
               raw_sha256=x["raw_sha256"],result_sha256=x["result_sha256"])
        if corrected:
            check(integer(x["valid_at_barrier"])==shown==size and integer(x["min_margin_ns"])>505000000 and
                  integer(x["min_commit_margin_ns"])>5000000 and integer(x["preparation_io_limit"])==6 and
                  integer(x["preparation_api_calls"])>=4*size+11)
            y.update(valid_at_barrier=size,min_margin_ns=integer(x["min_margin_ns"]),
                     min_commit_margin_ns=integer(x["min_commit_margin_ns"]),
                     refresh_s=number(x["refresh_ns"])/1e9,pause_s=number(x["pause_ns"])/1e9,
                     preparation_api_calls=integer(x["preparation_api_calls"]),
                     preparation_cpu_s=number(x["preparation_cpu_seconds"]))
        out[unit]=y
    return out

def compare(original,fixed):
    left=load(original,False)
    right=load(fixed,True)
    result=[]
    for unit,(size,workers) in TARGET.items():
        a,b=left.get(unit),right.get(unit)
        link=dict(unit=unit,size=size,workers=workers,initial=a,corrected=b,paired=False)
        if a and b:
            check(a["raw_sha256"]!=b["raw_sha256"] and a["result_sha256"]!=b["result_sha256"])
            link.update(paired=True,
              change_in_snapshot_count=b["applied_unexpired_snapshot"]-a["applied_unexpired_snapshot"],
              change_in_10s_count=b["by_horizon"][1]-a["by_horizon"][1],
              change_in_60s_count=b["by_horizon"][3]-a["by_horizon"][3],
              change_in_convergence_s=(b["convergence_s"]-a["convergence_s"])
                if a["convergence_s"] is not None and b["convergence_s"] is not None else None)
        result.append(link)
    return dict(paired=sum(x["paired"] for x in result),additional_primary_units=0,horizons_s=[5,10,30,60],
                paired_by_stimulus_only=True,comparisons=result)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("original",type=Path)
    parser.add_argument("fixed",type=Path)
    args=parser.parse_args()
    try:
        x=compare(parse(args.original.read_text(encoding="utf-8-sig")),parse(args.fixed.read_text(encoding="utf-8-sig")))
        print(json.dumps(x,separators=(",",":"),allow_nan=False))
        return 0 if x["paired"]==len(TARGET) else 2
    except Exception:
        print("summary_rejected",file=sys.stderr)
        return 3

if __name__=="__main__":sys.exit(main())
