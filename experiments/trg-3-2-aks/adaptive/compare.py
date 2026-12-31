"""Public comparison of verified reports. Run review.py on both private replicas first."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
import prepare

BASE={
    "r05-r07":"4d8e846f868f8aa7c21b0051bb81b1fa351d0d96a7117286f241b71e51989609",
    "r08-r10":"d8930c2c6606ae5cfef9eff8afba9cc0611bd82da525ffc221c661206dff23ef",
}
CLASSES=("High","Medium","Low")
def need(flag,why):
    if not flag:
        raise ValueError(why)

def history(aks,h):
    prev="074155c3b2c418cb0f7110a46e9153d97064860e86c314b760ccaf3eb75aad18"
    ranks={}
    for folder,pin in BASE.items():
        raw=(aks/"runs/p5-direct"/folder/"rejeu.json").read_bytes()
        need(hashlib.sha256(raw).hexdigest()==pin,"historical report")
        doc=json.loads(raw)
        need(doc["summary"]["verdict"]=="VERIFIED" and len(doc["pairs"])==3,"historical batch")
        for p in doc["pairs"]:
            n=p["rank"]
            need(n==5+len(ranks) and p["previous"]==prev and p["verdict"]=="VERIFIED"
                 and p["copies"]==p["verified_arms"]==len(p["arms"])==2 and p["nominal_s"]==72
                 and {x["strategy"] for x in p["arms"]}=={"Adaptive","PeriodicUniform"},"HG pair")
            a,=[v for v in p["arms"] if v["strategy"]=="Adaptive"]
            pair=h.QUEUE[n-1]
            need(a["unit"]==pair["pair_id"]+"-adaptive" and p["budget_cpm"]==pair["budget_cpm"]
                 and p["warmup_ms"]==pair["warmup_ms"] and a["verified"] and a["signatures"]==24,"lineage")
            ranks[n]=a
            prev=p["sha"]
    return ranks

def rows(files,aks,review,table):
    h=review.reader()
    before=history(aks,h)
    seen=set()
    for path in files:
        r=json.loads(path.read_bytes())
        n=int(r["block"][1:])
        pair=h.QUEUE[n-1]
        a=before[n]
        z,=r["arms"]
        need(r["block"]==f"h{n:02}" and n not in seen and r["operator_image"]==prepare.DIGEST
            and r["source_pair"]==pair["pair_id"] and r["budget"]==pair["budget_cpm"]
            and r["delay_ns"]==0 and z["signatures"]==24 and z["publications"]==12,"retest")
        need(len(list(table.rows(r)))==3,"classes")
        seen.add(n)
        budget=r["budget"]
        for x in (a,z):
            c=x["classes"]
            need(set(c)==set(CLASSES) and sum(k["gets"] for k in c.values())==x["costs"]["nominal"]["gets"]
                and sum(k["detected"] for k in c.values())==x["detections"]==12-x["censored"],"totals")
            for level in CLASSES:
                t=x["multi"]["timing"]["classes"][level]
                s=c[level]
                need(s["n"]==s["detected"]+s["censored"]==4 and s["tau_s"]==1080//budget and
                    s["gaps"]==t["n"] and s["over_tau"]==t["over_tau"] and
                    s["right_missing"]==t["late_breakdown"]["right_censored"],"class")
        need(z["multi"]["timing"]["periods_ns"]==review.period88(budget,"Adaptive"),"periods")
        old=a["costs"]["nominal"]["gets"]
        new=z["costs"]["nominal"]["gets"]
        cost=z["overhead"]
        need(0<cost["peak_get_60s"]<=new and cost["within_60s_budget"] is (cost["peak_get_60s"]<=budget)
            and cost["within_72s_budget"] is (new<=budget*6//5),"cost")
        for level in CLASSES:
            out=dict(block=r["block"],stimulus=pair["pair_id"],budget=budget,priority=level,tau_s=1080//budget)
            for x,label in ((a,"hg"),(z,"b")):
                c=x["classes"][level]
                for k in ("gaps","over_tau","right_missing","max_gap_ns","gets","detected","censored"):
                    out[label+"_"+k]=c[k]
                out[label+"_by10"]=c["horizons"]["10"]["by"]
                out[label+"_rmst_lo_ns"],out[label+"_rmst_hi_ns"]=c["mean_restricted_30s_ns"]
            extras=dict(hg_total_get=old,b_total_get=new,delta_get=new-old,b_peak_get_60s=cost["peak_get_60s"],
                b_within_60s=cost["within_60s_budget"],b_within_72s=cost["within_72s_budget"],
                b_kubernetes_get=cost["kubernetes_get"],hg_archive_sha256=a["archive_sha"],
                b_archive_sha256=z["archive_sha256"],b_result_sha256=r["result_sha256"])
            for key in ("hg_archive_sha256","b_archive_sha256","b_result_sha256"):
                need(re.fullmatch("[0-9a-f]{64}",extras[key]),"sha")
            out.update({k:v if level=="High" else None for k,v in extras.items()})
            yield out

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,required=True)
    p.add_argument("reports",type=Path,nargs="+")
    args=p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"replay"
        prepare.make(args.aks_root,path)
        sys.path.insert(0,str(path))
        import review,table
        data=sorted(rows(args.reports,args.aks_root,review,table),key=lambda x:(x["block"],CLASSES.index(x["priority"])))
    w=csv.DictWriter(sys.stdout,fieldnames=data[0],lineterminator="\n")
    w.writeheader()
    w.writerows(data)
