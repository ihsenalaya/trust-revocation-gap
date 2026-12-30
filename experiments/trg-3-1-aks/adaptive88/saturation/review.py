"""Private in-memory replay. Inputs are two independently downloaded byte dictionaries.
No cluster or Blob credentials. Output deliberately omits Pod, account and node identifiers.
"""
import base64
import csv
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import types
from statistics import median
HERE=Path(__file__).resolve().parent
AKS=HERE.parents[1]
sys.path.insert(0,str(HERE))
import parallel
from layout import BASE,SAT,FAMILY,LIMIT,layout,need,verify_inputs

def sha(b):return hashlib.sha256(b).hexdigest()


def reader():
    # Keep the actual independent HG raw-trace checks. No transport, Azure
    # startup or historical chain launcher is evaluated from that module.
    path=AKS/"hg/independent.py"
    raw=path.read_bytes()
    need(sha(raw)=="62473be8c9cd704ac592e4a174d4eb60ce36e74f3628afc67d11a16d4fc09f32","hg-reader")
    t=raw.decode()
    code=t[:t.index("STORES=")]+t[t.index('STAGE="entry"'):t.index("class LocalOnly")]+t[t.index("def unique("):t.index("def partial_proof(")]
    h=types.ModuleType("independent88")
    h.PINS=json.loads((AKS/"hg/images.json").read_bytes())["pins"]
    exec(compile(code,str(path),"exec"),h.__dict__)
    need(h.MODULES==h.UNCHANGED and h.BINARY==BASE,"hg-pins")
    h.QUEUE=h.main_queue()
    h.multi_audit=lambda *args:parallel.audit(h,*args)
    return h


def period88(budget,strategy):
    need(strategy=="Adaptive" and budget in (120,180),"period")
    tau=(1080//budget)*10**9
    # Lower Low-period by 250 ms, keep the old aggregate rate or lower.
    from fractions import Fraction
    rate=Fraction(3,2*tau)+Fraction(1,tau)-Fraction(1,tau-250_000_000)
    return dict(High=tau//2,Medium=math.ceil(1/rate),Low=tau-250_000_000)


def plan_refs(h,plan,arm,d,opened,pre,prior,pin):
    h.select_rank(arm["rank"])
    h.FIRST,h.LAST=arm["first"],arm["last"]
    h.BINARY=arm["binary"]
    pair=h.QUEUE[d["stimulus"]-1]
    h.PAIR,h.WARMUP=pair["pair_id"],pair["warmup_ms"]
    need(h.BINARY==SAT and arm["workers"] in (1,4),"operator")
    h.periods_ns=lambda s:period88(h.BUDGET,s)
    h.FLAGS=[f"--max-concurrent-reconciles={arm['workers']}" if f=="--max-concurrent-reconciles=1" else f for f in h.FLAGS]
    need(h.BUDGET==pair["budget_cpm"]==d["budget"],"budget")
    refs={s:d["registry"]+"/trg/p5@sha256:"+v[0] for s,v in zip(h.SLOTS,h.PAIRS)}
    ids={refs[s]:["sha256:"+h1,"sha256:"+h2] for s,(h1,h2) in zip(h.SLOTS,h.PAIRS)}
    link=plan["lineage"]
    strategy=arm["strategy"]
    unit=h.PAIR+"-"+strategy.lower()
    orig=d["stimulus"]
    idx=pair["order"].index(strategy)
    need(link["id"]==unit and link["block_position"]==idx+1 and link["bloc"]=="historique_31-p5-"+str(orig)
         and link["source_sha256"]=="ac50a6f2b1ad61e8ead69e9833a2a411c510b6f3c19d9ef42d84d5d087cb5bbe"
         and link["primary_sha256"]==h.MODULES["primary.jsonl"] and link["source_commit"]=="76c01618f5ec49505b9accba4ce3d8e60745bc19"
         and link["version_source"]=="2.2-kind" and link["version"]==h.VERSION and link["famille"]=="historique_31"
         and link["etape"]=="main" and link["serie"]=="p5" and link["protocole_sha256"]==h.VERSIONS["2.2-kind"]
         and link["execution"]["workers"]==1 and link["series_position"]==2*orig-1+idx,"source-line")
    e=link["stimulus"]
    need(e["id"]==unit and e["strategy"]==strategy and e["block"]==orig and h.exact(e["pair"],pair)
         and h.exact(link["execution"]["window"],{k:pair[k] for k in ("duration_s","warmup_ms","events")}),"stimulus")
    expected=dict(schema="trg.aks.adaptive88s.plan/1",campaign=h.CAMPAIGN,protocol=FAMILY,version=FAMILY,
        famille=FAMILY,serie="p5",rank=arm["rank"],run=d["run"],arm=arm["arm"],uid=arm["uid"],
        delay_ns=d["delay_ns"],stimulus=orig,spec=pin,unit=unit,lineage=link,warmup_ms=h.WARMUP,
        version_source=link["version_source"],target="aks",revision=d["revision"],operator_sha256=arm["binary"],
        workers=arm["workers"],min_spacing_ns=d["min_spacing_ns"],operator_flags=h.FLAGS,modules=h.MODULES,runner_sha256=h.RUNNER,dual_sha256=h.DUAL,registry=d["registry"],
        images=list(refs.values()),image_ids=ids,slots=list(h.SLOTS),pair=pair,duration_s=72,events=pair["events"],
        pilot=False,calibration=False,opening_sha256=opened,pre_sha256=pre,attempt=arm["attempt"],
        strategy=strategy,namespace=arm["namespace"],previous_result_sha256=prior)
    need(h.exact(plan,expected),"plan")
    return refs


def overhead(h,files,ctx,delay):
    metrics=ctx["by"]["metrics"]
    def series(k):
        vals=[]
        for row in metrics:
            xs=[float(line.split()[1]) for line in row["result"]["lines"] if line.startswith(k+" ")]
            if not xs: return None
            need(len(xs)==1 and math.isfinite(xs[0]) and xs[0]>=0,"metric")
            vals.append(xs[0])
        return vals
    cpu=series("process_cpu_seconds_total")
    rss=series("process_resident_memory_bytes")
    need(cpu is None or cpu[1]>=cpu[0],"cpu-reset")
    selected=lambda t:ctx["origin"]<=t<ctx["cut"]
    calls=[r for r in h.lines(files["transport"]) if selected(r["start_clock_mono_ns"])]
    gets=[r for r in h.lines(files["access"]) if r["route"]=="get" and selected(h.bounds(r)[0])]
    durations=[h.bounds(r)[1]-h.bounds(r)[0] for r in gets]
    need(len(gets)>0 and min(durations)>=delay,"source-load")
    return dict(cpu_s=None if cpu is None else round(cpu[1]-cpu[0],8),
        rss_start_bytes=None if rss is None else int(rss[0]),rss_end_bytes=None if rss is None else int(rss[1]),
        kubernetes_total=len(calls),kubernetes_get=sum(x["method"]=="GET" for x in calls),
        kubernetes_status_put=sum(x["method"]=="PUT" and x["path"].endswith("/status") for x in calls),
        kubernetes_error=sum(x["failed"] or x["code"]>=400 for x in calls),source_get=len(gets),
        source_duration_min_ns=min(durations),source_duration_median_ns=median(durations),
        source_duration_max_ns=max(durations))


def verify(a,b,block,attempt=1,digest=None,revision=None):
    """No partial publication. Use filenames relative to a88/a88s-<block>-NN/."""
    need(a is not b and set(a)==set(b),"backup-set")
    def read(name):
        need(type(a[name]) is bytes and a[name] and type(b[name]) is bytes and a[name]==b[name],"backup")
        return a[name]
    h=reader()
    h.read=read
    opening=read("opening.json")
    op=h.decode(opening)
    raw=read("result.json")
    r=h.decode(raw)
    d=op["configuration"]
    spec=h.sha(h.pack(d))
    planned=verify_inputs(types.SimpleNamespace(**d,attempt=attempt))
    need(d["block"]==block and h.exact(planned,layout(block,attempt)) and
         all(h.exact(d[k],v) for k,v in planned.items()) and d["pins"]==h.PINS,"plan-input")
    need((not digest or d["digest"]==digest) and (not revision or d["revision"]==revision),"image-source")
    # ConfigMap text uses LF on both operating systems.
    expected={k:sha((HERE/k).read_text(encoding="utf-8").encode()) for k in ("trial.py","layout.py")}
    expected["replica.py"]=sha((AKS/"first/spool/dual.py").read_text(encoding="utf-8").replace("q1/","a88/").encode())
    need(h.exact(expected,d["code"]),"collector-code")
    who=op["identity"]
    need(set(who)=={"boot","time_ns","uid"} and all(h.hex64(v) for v in who.values()) and r["identity"]==who,"identity")
    need(op["contract"]==r["contract"]==FAMILY and op["spec"]==r["spec"]==spec and op["run"]==r["run"]==d["run"]
         and op["block"]==r["block"]==block and op["started"]==r["started"] and
         r["opening_sha256"]==sha(opening) and r["phase"]=="close" and not r.get("error")
         and r["completed"] is True and len(r["attempts"])==2,"incomplete")
    pre=h.clock(h.receipt("clock-pre.json",r["pre_sha256"]),who)
    proof=h.receipt("clock.json",r["clock_sha256"])
    full=h.clock(proof,who,pre)
    need(len(pre)==481 and h.triple(r["started"])[2]<=pre[0][0] and full[-1][2]<=h.triple(r["ended"])[0],"clock")
    prior=None
    last=pre[-1][2]
    keys,procs,atas=set(),set(),set()
    stable={}
    out=dict(run=d["run"],block=block,contract=FAMILY,source_pair=h.QUEUE[d["stimulus"]-1]["pair_id"],
        operator_image=d["digest"],revision=d["revision"],budget=d["budget"],delay_ns=d["delay_ns"],
        main_series=False,seconds=72,pre_count=len(pre),clock_span_ns=proof["span_ns"],copies=2,
        opening_sha256=sha(opening),result_sha256=sha(raw),spec_sha256=spec,arms=[])
    used={"opening.json","clock-pre.json","result.json","clock.json"}
    for x,s in zip(d["items"],r["attempts"]):
        h=reader()
        h.read=read
        need(all(s[k]==x[k] for k in ("attempt","arm","uid","strategy","namespace","workers")) and
            s["completed"] is True and s["attempted"] is True and s["measurement_started"] is True
            and not s.get("error") and not s.get("forced_stop") and not s.get("unexpected_exit") and
            s["operator_exit"]==0 and s["phase"]=="acquired" and s["acquisition_phase"]=="clock","arm")
        need(last<=h.triple(s["started"])[0]<=s["started"][2]<h.triple(s["ended"])[0]<=s["ended"][2]<=r["ended"][0],"order")
        prefix=x["attempt"]+"/"
        for k in ("plan.json","result.json",*(part["name"] for part in s["parts"])):
            used.add(prefix+k)
        need(h.exact(h.receipt(prefix+"result.json",s["result_sha256"]),{k:v for k,v in s.items() if k!="result_sha256"}),"receipt")
        plan=h.receipt(prefix+"plan.json",s["plan_sha256"])
        refs=plan_refs(h,plan,x,d,sha(opening),r["pre_sha256"],prior,spec)
        files=h.archive(s)
        clocks=h.clock(h.decode(files["clock"]),who,pre)
        need(clocks==full[:len(clocks)] and len(clocks)==s["clock_samples"] and clocks[-1][2]<=s["ended"][0],"arm-clock")
        need(s["key_sha256"] not in keys and s["operator_identity"] not in procs,"reuse")
        keys.add(s["key_sha256"])
        procs.add(s["operator_identity"])
        public,ctx=h.arm_audit(files,s,plan,refs,who)
        need(s["started"][2]<=ctx["times"][0] and ctx["times"][3]<=clocks[-1][0],"edges")
        need(len(set(ctx["uids"].values()))==12 and not set(ctx["uids"].values()).intersection(atas),"assessment-reuse")
        atas.update(ctx["uids"].values())
        need(stable.setdefault(x["namespace"],ctx["ready"])==ctx["ready"],"workload-replaced")
        extra=overhead(h,files,ctx,d["delay_ns"])
        need(public["multi"]["traffic"]["arrivals_72s"]==extra["source_get"]==sum(z["gets"] for z in public["classes"].values()),"class-cost")
        out["arms"].append(dict(arm=x["arm"],uid=x["uid"],operator_sha256=x["binary"],
            archive_sha256=s["compressed_sha256"],result_sha256=s["result_sha256"],overhead=extra,**public))
        prior=s["result_sha256"]
        last=s["ended"][2]
    need(set(a)==used,"unexpected-files")
    return out


if __name__=="__main__":
    # JSON array of 2 dictionaries. Values must be base64 of the original bytes.
    a,b=[{k:base64.b64decode(v,validate=True) for k,v in copy.items()} for copy in json.load(sys.stdin)]
    result=verify(a,b,sys.argv[1],int(sys.argv[2]),*sys.argv[3:])
    print(json.dumps(result,sort_keys=True,allow_nan=False))
