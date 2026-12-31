"""In-memory data-shape tests only. No acquisition and no output files."""
import csv
import io
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import report as R
from check import expect_refusal

def sample(ed,pair):
    B=R.reader("bilan",ed)
    plan=B.H.plan()
    plan["positions"]=[dict(q,id=q["id"]+("-"+ed if q["pair"]==1 or ed=="r2" else ""))
                       for q in plan["positions"]]
    rows=[]
    for p in B.H.positions():
        if p["pair"]!=pair:continue
        row=dict.fromkeys(B.NUM|B.BOOL|B.SHA|B.TEXT|set(R.ADDED),"")
        nv=p["arm"]=="NeuVector"
        row.update(phase=ed,arm=p["arm"],verdict="PASS",attribution="INCONCLUSIVE",placement=p["placement"],
            stimulus=p["stimulus"],counted=False,counted_in_edition=True,baseline_ok=True,
            run=p["id"]+"-"+ed,source_run=p["id"],plan_sha256=R.sha(B.pack(plan)),
            tools_sha256="b"*64,control_digest="sha256:"+"c"*64,http_digest="sha256:"+"d"*64,
            raw_sha256=R.sha(p["id"].encode()),projection_sha256=R.sha((p["id"]+"/projection").encode()),
            pair=pair,order=p["order"],engine_cpu_ns=200,engine_peak_rss_bytes=900,
            total_cpu_ns=300 if nv else 200,peak_sum_rss_bytes=900,decision_processes=1,decision_containers=1,
            filter_observations=0,reason="new_physical_pair")
        if pair==1 or (pair==2 and p["order"]==1):
            control=pair==1 and not nv
            row.update(reason="matched_new_build" if control else ("recovery_state_unknown" if pair==1 else "preflight_only_no_fresh_grant"),
                       source_sha256="e"*64,source_seal_sha256="f"*64,retry_of="" if control else "e"*64)
        if nv:
            row.update(controller_processes=1,controller_containers=1,enforcer_processes=2,enforcer_containers=2,
                       adapter_processes=1,adapter_containers=1,adapter_cpu_ns=100,adapter_peak_rss_bytes=400)
        else:row.update(agent_processes=1,agent_containers=1)
        for flow in B.FLOWS:
            for part,n in B.STAGES.items():
                row.update({flow+"_"+part+"_n":n,flow+"_"+part+"_ok":n})
            row[flow+"_connect_timeout"]=0
        if p["stimulus"]=="quarantine":
            row.update(filter_observations=120,post_decision_n=235,post_decision_ok=0,target_during_ok=5,
                       decision_after_signal_ns=1,loss_before_decision=0,stable_censored=False,
                       recovery_lo_ns=1,recovery_hi_ns=2,confirmed_lo_ns=1,confirmed_hi_ns=2,
                       stable_start_lo_ns=1,stable_start_hi_ns=2,restored=True,returns_after_confirmation=0)
            if nv:row.update(nv_dispatch_ns=1,nv_observed_ns=2)
            else:row.update(target_health_during_ok=4,verdict="FAIL")
        rows.append(row)
    return rows

def encode(rows):
    s=io.StringIO()
    w=csv.DictWriter(s,fieldnames=sorted(rows[0]),lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return s.getvalue().encode()

def main():
    for ed,pairs in (("r1",[1]),("r2",list(range(2,9)))):
        files={f"{ed}-{n:02}.csv":encode(sample(ed,n)) for n in pairs}
        report=R.audit(ed,files)
        assert b"FAIL" in report and b"comparison-" not in report
        first=next(iter(files))
        rows=sample(ed,pairs[0])
        def test(entries):return R.audit(ed,{first:encode(entries)})
        for data in ([rows[0]],rows[::-1],rows*2):
            expect_refusal(lambda:test(data))
        for k,v in (("phase","qualification"),("source_run","foreign"),("counted",True),
                    ("counted_in_edition",False),("raw_sha256",rows[1]["raw_sha256"]),
                    ("control_digest","sha256:"+"5"*64),("target_during_n",239),
                    ("plan_sha256","0"*64),("total_cpu_ns",44),("retry_of","0"*64)):
            expect_refusal(lambda:test([dict(rows[0],**{k:v}),rows[1]]))
    print("Offline accounting tests OK. No measurements written.")

if __name__=="__main__":main()
