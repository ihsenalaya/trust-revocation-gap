"""Contract tests on ephemeral synthetic records. No reads from any live journal."""
import csv
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import sys
import export22 as e
import synthese as s

sys.path.append(str(Path(__file__).resolve().parents[1]))
import test_export as fixture


class Supplementary(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(temp.cleanup)
        self.base=Path(temp.name).resolve()
        self.logs=self.base/"logs"
        self.logs.mkdir()
        self.events=[]
        self.pin=e.CURRENT
        self.campaign="PRIVATE-TEST"
        self.roster=[dict(exp="p3",id=k,size=n,workers=w,block=int(k.split("-")[2]),
                          reason="pods_followup_below_3",original_attempt="PRIVATE-prior")
                     for k,(pseudo,n,w) in e.CONTROLS.items()]
        self.plan={}
        e.control_slots(self.plan,self.roster)
        self.enterContext(mock.patch.object(e,"authenticated_journal",return_value=self.events))

    def issue(self,t,i):
        self.pilot=t
        key=fixture.Extract.record(self,stage="supplementary",num=i)
        result=self.logs/(key+"-result.jsonl")
        row=json.loads(result.read_bytes())
        n=t["size"]
        # Expand the fixture's test cohort and preserve its timings.
        row.update(size=n,workers=t["workers"],block=t["block"],pilot=False,effective=n)
        row["metrics"]["workers"]=t["workers"]
        row["artifacts"]=[dict(row["artifacts"][0],slot=f"d{x:03}",ref=f"PRIVATE-{x}") for x in range(n)]
        row["counts"]={k:n for k in row["counts"]}
        row["by_horizon"]={str(h):dict(confirmed=n,total=n) for h in e.HORIZONS}
        fixture.write(result,row)

    def test_isolation(self):
        for i,t in enumerate(self.roster,1):
            self.issue(t,i)
        tables,summary=e.summarize(self.base,self.pin,self.campaign,self.plan)
        self.assertEqual(summary["totals"]["supplementary"]["first"]["analyzed"],4)
        self.assertEqual(summary["totals"]["supplementary"]["first"]["cohort_digests"],260)
        self.assertEqual(tables["main_waves.csv"][1],[])
        self.assertEqual(tables["pilot_waves.csv"][1],[])
        self.assertNotIn("PRIVATE",str(tables))
        for filename,(fields,rows) in tables.items():
            with (self.base/filename).open("x",newline="") as f:
                out=csv.DictWriter(f,fieldnames=fields)
                out.writeheader()
                out.writerows(rows)
        fixture.write(self.base/"summary.json",summary)
        historic=[dict(first="True",status="ok",block=b,size=n,workers=w,pods_utc_end_s=2.95,
            pods_mono_start_s=2.94,convergence_s=5,**{f"confirmed_{h}":n for h in s.HORIZONS})
            for b,n,w in s.SUPPLEMENTARY.values()]
        with (self.base/"p3-attempts.csv").open("x",newline="") as f:
            out=csv.DictWriter(f,fieldnames=list(historic[0]))
            out.writeheader()
            out.writerows(historic)
        controls=s.controls(self.base,self.base)
        self.assertEqual([x["control_status"] for x in controls],["ok"]*4)
        self.assertIn("4/4",s.control_note(controls))

    def test_terminal_without_replay(self):
        self.issue(self.roster[0],1)
        self.events.pop()
        tables,summary=e.summarize(self.base,self.pin,self.campaign,self.plan)
        self.assertEqual(summary["totals"]["supplementary"]["first"]["ended_without_replay"],1)
        self.assertFalse(tables["supplementary_waves.csv"][1])

    def test_missing_does_not_create_measurements(self):
        tables,summary=e.summarize(self.base,self.pin,self.campaign,self.plan)
        self.assertEqual(summary["totals"]["supplementary"]["first"]["not_started"],4)
        self.assertFalse(tables["supplementary_waves.csv"][1])

    def test_extra_control_rejected(self):
        self.issue(self.roster[0],1)
        self.events[0]["trial"]="supp-p3-unknown"
        with self.assertRaises(ValueError):
            e.summarize(self.base,self.pin,self.campaign,self.plan)

    def test_contrast_grammar(self):
        rows=[dict(metric="convergence_s",size=10,p_holm=.03125)]
        self.assertIn("Seule la convergence",s.significance(rows))
        self.assertIn("Aucun contraste",s.significance([]))
        self.assertIn("2 contrastes",s.significance(rows+rows))


if __name__=="__main__":
    unittest.main()
