"""Materialize one private 3.2D runner and reader. Never touch the B files."""
import argparse
import hashlib
import re
import tempfile
from pathlib import Path
from types import SimpleNamespace
HERE=Path(__file__).resolve().parent
def sha(data):
    return hashlib.sha256(data).hexdigest()
def parent(file,pin):
    p=HERE.parent/file
    raw=p.read_bytes()
    if sha(raw)!=pin:
        raise ValueError(f"{file}: expected 956306f")
    return raw.decode()
p=parent("prepare.py","dc418b4c537745dad0f3e22ee0c947ae5aa8708020bab35e2b18856f0a7198ea")
scope={"__name__":"parent32b","__file__":str(HERE.parent/"prepare.py")}
exec(compile(p,"parent32b","exec"),scope)
base=SimpleNamespace(**scope)
one=base.one
binary=(HERE/"binary.sha256").read_text().strip()
if binary!="f0ad0832e1d520c1aca66830c0f19524ae693bb20ce1d4c28576e4313bcca261":
    raise ValueError("unexpected binary")
def make(aks,dest,digest):
    if (not re.fullmatch("sha256:[0-9a-f]{64}",digest)
        or digest in (base.DIGEST,"sha256:"+"0"*64)):
        raise ValueError("need a distinct pinned D image")
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"b"
        base.make(aks,path)
        files={f.name:f.read_bytes().decode() for f in path.iterdir() if f.name!="SHA256SUMS"}
    for f,t in files.items():
        t=t.replace("A88B","A88D").replace("adaptive88b","adaptive88d")
        t=t.replace("A32B","A32D").replace("a32b-","a32d-").replace("adaptive32b-hg-v1","adaptive32d-hg-v1")
        files[f]=t
    files["layout.py"]=one(one(files["layout.py"],base.DIGEST,digest),
        "7d2a44b8f78d0a1256932889790eda97a92d886401910f6ee9ee1870ade30808",binary)
    # Keep all three existing binary checks and additionally pin the active arm.
    files["trial.py"]=one(files["trial.py"],'file_sha(Path("/adaptive88d"))==WINDOW',
        'file_sha(Path("/adaptive88b"))=="7d2a44b8f78d0a1256932889790eda97a92d886401910f6ee9ee1870ade30808" and file_sha(Path("/adaptive88d"))==WINDOW')
    t=files["review.py"]
    if 'link["version_source"]=="1.0" and link["position_source"]=={5:36,6:38,7:47,8:49,9:60,10:61}[orig]' not in t:
        raise ValueError("HG 1.0 lineage")
    t=t[:t.index("    tau=(1080//budget)")] + '''    d=(3050,4350,5750) if budget==180 else (4550,6750,8750)
    return dict(zip(("High","Medium","Low"),(t*10**6 for t in d)))


''' + t[t.index("def plan_refs("):]
    t=one(t,"    return dict(peak_get_60s=", '''    # All source receipts, including warmup and the end-of-window snapshots.
    # Run this independently of the scheduler's counter and the nominal window.
    trace=sorted(h.bounds(r)[0] for r in h.lines(files["access"]) if r["route"]=="get")
    full60,full72=(peak(trace,s*10**9) for s in (60,72))
    failures=[x for x in calls if x["failed"] or x["code"]>=400]
    expected=sum(x["method"]=="GET" and not x["failed"] and x["code"]==404 and
        x["path"].split("?")[0].rstrip("/").endswith("/configmaps/trustgap-fault-injection") for x in failures)
    return dict(trace_get=len(trace),trace_peak_60s=full60,trace_peak_72s=full72,
        trace_within_60s_budget=full60<=h.BUDGET,trace_within_72s_budget=full72<=h.BUDGET*6//5,
        kubernetes_expected_fault_selector_404=expected,kubernetes_other_errors=len(failures)-expected,
        peak_get_60s=''')
    files["review.py"]=t
    comp=parent("compare.py","5a48353d8f0512ae61df094c8e576a2ac37e42996e1a5383e471995ca6837bae")
    comp=one(comp,"import prepare","from layout import DIGEST")
    comp=one(comp,"prepare.DIGEST","DIGEST")
    comp=one(comp,"((a,\"hg\"),(z,\"b\"))","((a,\"hg\"),(z,\"d\"))")
    comp=re.sub(r"\bb_", "d_",comp)
    comp=one(comp,'d_kubernetes_get=cost["kubernetes_get"]','''d_kubernetes_get=cost["kubernetes_get"],
                d_expected_fault_selector_404=cost["kubernetes_expected_fault_selector_404"],
                d_other_kubernetes_errors=cost["kubernetes_other_errors"],
                d_trace_peak_60s=cost["trace_peak_60s"],d_trace_peak_72s=cost["trace_peak_72s"],
                d_trace_within_60s=cost["trace_within_60s_budget"],d_trace_within_72s=cost["trace_within_72s_budget"]''')
    comp=one(comp,'        for level in CLASSES:\n            out=dict(','''        need(0<cost["peak_get_60s"]<=cost["trace_peak_60s"]<=cost["trace_peak_72s"]<=cost["trace_get"]
            and new<=cost["trace_peak_72s"] and cost["trace_within_60s_budget"] is (cost["trace_peak_60s"]<=budget)
            and cost["trace_within_72s_budget"] is (cost["trace_peak_72s"]<=budget*6//5)
            and cost["kubernetes_expected_fault_selector_404"]+cost["kubernetes_other_errors"]==cost["kubernetes_error"],"trace-cost")
        for level in CLASSES:
            out=dict(''')
    comp=comp[:comp.index("    with tempfile.TemporaryDirectory()")] + '''    import review,table
    data=sorted(rows(args.reports,args.aks_root,review,table),key=lambda x:(x["block"],CLASSES.index(x["priority"])))
''' + comp[comp.index("    w=csv.DictWriter"):]
    files["compare.py"]=comp
    for name,text in files.items():
        if name.endswith(".py"):compile(text,name,"exec")
    dest=Path(dest)
    dest.mkdir(exist_ok=False)
    for name,text in files.items():
        with (dest/name).open("xb") as f:f.write(text.encode())
    (dest/"SHA256SUMS").write_bytes("".join(sha(text.encode())+"  "+f+"\n" for f,text in sorted(files.items())).encode())

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--aks-root",type=Path,required=True)
    parser.add_argument("--dest",type=Path,required=True)
    parser.add_argument("--digest",required=True)
    args=parser.parse_args()
    make(args.aks_root,args.dest,args.digest)
