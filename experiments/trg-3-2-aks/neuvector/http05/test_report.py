"""Offline schema regressions only. No acquisition and no measurement files."""
import argparse
from pathlib import Path
import subprocess
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import report as R
from report import D
TOOLS=None
AKS=None

def fixture(n):
    B=R.parent().reader("bilan","h5")
    plan=B.H.plan()
    if R.sha(B.pack(plan)+b"\n")==R.E.build.PLAN:
        for x in plan["positions"]:x["id"]+="-h5"
    rows=[]
    events=[]
    for p in (p for p in plan["positions"] if p["pair"]==n):
        row=dict.fromkeys(sorted(B.NUM|B.BOOL|B.SHA|B.TEXT|R.EXTRA),"")
        nv=p["arm"]=="NeuVector"
        row.update(phase="h5",counted=False,counted_in_edition=True,baseline_ok=True,
                   run=p["id"],plan_sha256=R.sha(B.pack(plan)),verdict="PASS",attribution="INCONCLUSIVE",
                   tools_sha256=R.TOOLS,control_digest=R.CONTROL,http_digest=R.HTTP,
                   raw_sha256=R.sha(p["id"].encode()),projection_sha256=R.sha((p["id"]+"/fixture").encode()),
                   engine_cpu_ns=200,engine_peak_rss_bytes=900,total_cpu_ns=300 if nv else 200,
                   peak_sum_rss_bytes=900,decision_processes=1,decision_containers=1,filter_observations=0)
        row.update({k:p[k] for k in ("pair","order","arm","placement","stimulus")})
        if nv:
            row.update(controller_processes=1,controller_containers=1,enforcer_processes=2,enforcer_containers=2,
                       adapter_processes=1,adapter_containers=1,adapter_cpu_ns=100,adapter_peak_rss_bytes=400)
        else:row.update(agent_processes=1,agent_containers=1)
        for flow in B.FLOWS:
            for part,count in B.STAGES.items():
                row.update({flow+"_"+part+"_n":count,flow+"_"+part+"_ok":count})
            row[flow+"_connect_timeout"]=0
        meta={k:row[k] for k in D.CPU+["run","arm","raw_sha256"]}
        if p["stimulus"]=="control":events.append(dict(meta,action="none"))
        else:
            row.update(filter_observations=110,post_decision_n=235,post_decision_ok=0,target_during_ok=5,
                       loss_before_decision=0,decision_after_signal_ns=20_000_000,restored=True,
                       stable_censored=False,returns_after_confirmation=0,
                       stable_start_lo_ns=10,stable_start_hi_ns=20,confirmed_lo_ns=90,confirmed_hi_ns=100,
                       recovery_lo_ns=90,recovery_hi_ns=100)
            if nv:row.update(nv_dispatch_ns=50,nv_observed_ns=80)
            for i,op in enumerate(("withdraw","restore")):
                d=dict(meta,action=op,generation=i+9,send_lag_ns=1)
                def span(key,a,b):
                    d[key+"_lo_ns"]=a
                    d[key+"_hi_ns"]=b
                def wide(key,delta):span(key,delta-2*D.EPS,delta+2*D.EPS)
                wide("decision_from_signal",20_000_000)
                wide("decision_from_send",19_999_999)
                wide("issued_from_command",50)
                wide("independent_get_end_from_issue",40)
                span("journal_from_decision",1,2)
                span("first_from_decision",10,20)
                span("confirmation_from_decision",90,100)
                span("first_from_signal",20_000_010,20_000_020)
                span("confirmation_from_signal",20_000_090,20_000_100)
                wide("decision_to_command",50)
                span("command_to_confirmation",40-2*D.EPS,50+2*D.EPS)
                if nv:
                    d.update({k:1 for k in D.NV_KEYS})
                    d.update({k+"_ns":10 for k in D.NV[:5]+D.NV[6:9]})
                    d.update(decision_to_patch_intent_ns=50,decision_to_observed_ns=80)
                    wide("observed_from_decision",80)
                else:
                    span("activation_local",1,2)
                    span("activation_from_decision",51-2*D.EPS,52+2*D.EPS)
                events.append(d)
        rows.append(row)
    return rows,events

def tables(n,rows,events):
    a,b=R.names(n)
    return {a:R.csv_bytes(rows),b:R.csv_bytes(events,D.FIELDS)}

class Checks(unittest.TestCase):
    def test_matrix(self):
        items={}
        for n in range(1,9):items.update(tables(n,*fixture(n)))
        result=R.audit(range(1,9),items).decode()
        self.assertIn("8/8",result)
        self.assertIn("h5-08-delays.csv",result)
        self.assertNotIn("](comparison-",result)

    def test_reject_foreign(self):
        a,b=fixture(1)
        for key,bad in (("run","nv32h-01-1-r1"),("phase","comparison"),("counted",True),
                        ("http_digest",R.CONTROL),("projection_sha256",a[1]["projection_sha256"]),
                        ("target_before_n",19),("adapter_cpu_ns",0),("verdict","OK")):
            with self.assertRaises(ValueError):
                R.audit([1],tables(1,[dict(a[0],**{key:bad}),a[1]],b))

    def test_reject_clock_accounting(self):
        a,b=fixture(1)
        for index,key in ((0,"activation_local_lo_ns"),(1,"generation"),(1,"decision_from_signal_hi_ns"),
                          (2,"decision_to_patch_intent_ns"),(2,"nv_action_cpu_ns"),(3,"nv_lookups"),
                          (3,"snapshot2_ns"),(3,"recovery_from_decision_ns"),(3,"total_cpu_ns")):
            edited=[r.copy() for r in b]
            edited[index][key]=-1
            with self.assertRaises(ValueError):R.audit([1],tables(1,a,edited))
        for bad in (b[1:],b[::-1],b+b,[b[0]]*4):
            with self.assertRaises(ValueError):R.audit([1],tables(1,a,bad))

    def test_control_no_phase(self):
        a,b=fixture(4)
        b[0]["decision_from_signal_hi_ns"]=0
        with self.assertRaises(ValueError):R.audit([4],tables(4,a,b))

    def test_tools(self):
        if not TOOLS:self.skipTest("use --tools to check the private image-pinned edition")
        # A previous public test has already imported the *historical* plan.
        with self.assertRaisesRegex(ValueError,"shadow_reader"):R.load(TOOLS)
        child='''from pathlib import Path
import sys
sys.path.insert(0,sys.argv[1])
import report as R
P,_=R.load(Path(sys.argv[2]))
if len(sys.argv)>3:assert P.R.reader(Path(sys.argv[3])).N==5
assert R.D.nv_reader(P).__name__=="series"
assert len(P.H.positions())==16
'''
        subprocess.run([sys.executable,"-I","-B","-c",child,str(HERE),str(TOOLS),
                        *([str(AKS)] if AKS else [])],check=True)

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--tools",type=Path)
    cli.add_argument("--aks",type=Path)
    o=cli.parse_args()
    TOOLS,AKS=o.tools,o.aks
    unittest.main(argv=[sys.argv[0],"-v"])
