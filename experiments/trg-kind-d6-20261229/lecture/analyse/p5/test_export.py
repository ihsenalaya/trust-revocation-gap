"""Synthetic-only tests. All scratch files live by this script and are removed."""
from copy import deepcopy
import csv
import json
from pathlib import Path
import tempfile
import unittest

import export as x


def design(stage="main",b=120,number=1):
    label=f"p5v3-{b}-{number:02}"
    pair=dict(pair_id=label,order=[x.U,x.A],budget_cpm=b,duration_s=72,
              events=[dict(slot=s,event_id=label+"-"+s) for s in x.SLOTS])
    return [dict(id=("supp-" if stage=="supplementary" else "")+label+"-"+s.lower(),
                 exp="p5",strategy=s,pair=pair) for s in x.STRATEGIES]


def window(upper,gets,total):
    return dict(gets=gets,get_completions=gets,distinct_request_ids=gets,additional_gets_same_id=0,
        duration_ns=upper,start_mono_ns=500,end_mono_ns=500+upper,source_errors=0,collector_failures=0,
        increment_count_bounds=[gets,gets],counter_delta_minus_gets=total-gets,uncertain_increments=[],
        increment_without_arrival=[],arrival_without_increment=[])


def fixture(plan,stage,secret,touched=False,miss=False,tail=False):
    a=stage+"-"+plan["id"]+"-"+secret
    base=dict(stage=stage,trial=plan["id"],plan=plan,campaign="private-host",namespace="private-namespace",
              lane="kindnet",attempt=a,protocol="digest")
    records=[dict(base,tag="start",retry_of=None),dict(base,tag="end",status="censored" if miss else "ok"),
             dict(base,tag="replayed")]
    duration=30 if stage=="pilot" else 72
    cut=duration*x.NS
    total=12+int(tail)
    close=cut+6_000_000
    def snap(at,n):
        return dict(start_mono_ns=at,end_mono_ns=at+100,measured=n,possible=[n,n],overlapping_increments=[])
    accounting=dict(counter_delta=total,initial=snap(400,12),final=snap(500+close,12+total),
        operator_lifetime_verified=True,nominal=window(cut,12,total),between=window(close,total,total),
        tail_get_ids=["secret-id"] if tail else [],matched_operations=12+total,
        in_flight={key:dict(collector=[],source=[]) for key in x.CUTS})
    row=dict(attempt_id=a,campaign=base["campaign"],namespace=base["namespace"],target="kind-wsl",
             strategy=plan["strategy"],pair_id=plan["pair"]["pair_id"],budget_cpm=plan["pair"]["budget_cpm"],
             complete=True,source_complete=True,pilot=stage=="pilot",calibration=stage=="calibration",
             supplementary=stage=="supplementary",requests=[],events=[],checks={},accounting=accounting,
             calls_start=12,calls_end=12+total,duration_s=duration,source_cpm=12*60/duration,
             skipped_start=None,skipped_end=None,batches=0,retries=None,operator_uid="secret-identity",
             operator_uid_end="secret-identity",operator_identity_source="boot:pid:ticks",
             delta_calls_minus_requests=int(tail))
    for k,e in enumerate(plan["pair"]["events"]):
        slot=e["slot"]
        row["requests"].append(dict(slot=slot,status="OK",at_s=1+k,request_id="private-"+slot,id=str(k)))
        row["checks"][slot]=[-1,1,duration+1]
        if stage=="calibration":
            continue
        absent=k==0 and miss
        digest=k+(50 if touched else 0)
        row["events"].append(dict(slot=slot,event_id=e["event_id"],trusted_ready=True,
            signed_verified=True,observed_through_end=True,accepted_s=row["checks"][slot],
            version_initial=1,version_revoked=2,t0_bounds_s=[10,10.05],read_revoked=not absent,
            state_bounds_s=None if absent else [14.9,15.2],
            artifact_ref=f"private.invalid/control@sha256:{digest:064x}"))
    return records,row


class Export(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent,prefix="synthetic_")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)/"study"
        self.dest=self.root.parent/"report"
        self.logs=self.root/"continuation/logs"
        self.logs.mkdir(parents=True)
        (self.root/"continuation/inventory").mkdir()
        self.plan=dict(version="2.1-kind",stage="frozen",campaign="private-host",seed=20261227,
                       main=design(),supplementary=design("supplementary",180,20))
        buf=x.canonical(self.plan)
        self.digest=x.sha(buf)
        (self.root/"continuation/protocol.yaml").write_bytes(buf)
        (self.root/"protocol.yaml").write_bytes(buf)
        (self.root/"continuation/inventory/protocol.sha256").write_text(self.digest)

    def save(self,records,row=None):
        with (self.logs/"attempts.jsonl").open("a") as f:
            for record in records:
                f.write(json.dumps(dict(record,protocol=self.digest))+"\n")
        if row:
            (self.logs/(row["attempt_id"]+"-result.jsonl")).write_text(json.dumps(row)+"\n")

    def get(self,name):
        with (self.dest/f"p5-{name}.csv").open() as f:
            return list(csv.DictReader(f))

    def test_empty_ledger_and_destination_protection(self):
        out=x.export(self.root,self.dest)
        self.assertEqual(out["accepted"],0)
        self.assertEqual(len(self.get("qualifications")),6)
        self.assertFalse(any(r["uniform_cpm"] for r in self.get("costs")))
        with self.assertRaises(x.Error):
            x.export(self.root,self.dest)

    def test_requires_both_tags(self):
        a,b=self.plan["main"]
        records,row=fixture(a,"main","unmarked")
        self.save(records[:2])
        records,row=fixture(b,"main","pending")
        self.save(records[:1])
        out=x.export(self.root,self.dest)
        self.assertEqual(out["accepted"],0)
        self.assertEqual(out["journal"]["main"]["terminal_without_mark"],1)
        self.assertEqual(out["journal"]["main"]["pending"],1)

    def test_order_and_identity(self):
        records,row=fixture(self.plan["main"][0],"main","broken")
        self.save(records[::-1],row)
        with self.assertRaises(x.Error):
            x.export(self.root,self.dest)
        self.assertFalse(self.dest.exists())

    def test_one_arm_kept_without_pairing(self):
        self.save(*fixture(self.plan["main"][0],"main","only"))
        out=x.export(self.root,self.dest)
        self.assertEqual(out["rows"]["arms-classes"],3)
        self.assertEqual(out["rows"]["paired-classes"],0)
        self.assertEqual(out["pair_status"]["main"]["one_arm"],1)

    def test_disjoint_cohorts_and_censoring(self):
        for i,t in enumerate(self.plan["main"]):
            self.save(*fixture(t,"main",f"secret{i}",miss=i==1,tail=i==0))
        for i,t in enumerate(self.plan["supplementary"]):
            self.save(*fixture(t,"supplementary",f"secret{i+2}"))
        out=x.export(self.root,self.dest)
        self.assertEqual(out["accepted"],4)
        self.assertEqual(out["rows"]["windows"],8)
        self.assertEqual(out["rows"]["paired-effects"],6)
        self.assertEqual(out["decisions"]["main"]["censored"],1)
        costs=self.get("costs")
        self.assertEqual(costs[0]["unreconciled_pairs"],"1")
        self.assertEqual(costs[1]["unreconciled_pairs"],"0")
        self.assertEqual(costs[0]["comparable_in_stratum"],"False")
        high=next(r for r in self.get("paired-classes") if r["stage"]=="main" and
                  r["criticality"]=="High" and r["strategy"]==x.A)
        self.assertEqual((high["censored"],high["unknown_5s"],high["no_5s"]),("1","3","1"))
        self.assertEqual(high["yes_30s"],"3")
        text="".join(p.read_text() for p in self.dest.iterdir())
        for s in ("secret","private","sha256:","p5v3-","operator_uid",str(self.root)):
            self.assertNotIn(s,text)

    def test_unsuitable_pair_never_enters_estimator(self):
        for i,t in enumerate(self.plan["main"]):
            self.save(*fixture(t,"main",f"test{i}",touched=bool(i)))
        out=x.export(self.root,self.dest)
        self.assertEqual(out["pair_status"]["main"]["subject_mismatch"],1)
        self.assertEqual(out["rows"]["paired-effects"],0)

    def test_fraud_or_loss_is_rejected(self):
        for key in ("complete","source_complete","operator_uid_end","events","accounting"):
            records,row=fixture(self.plan["main"][0],"main","test")
            row.pop(key)
            with self.subTest(key=key),self.assertRaises((KeyError,x.Error)):
                x.derive(records[1],row,"A001")
        records,row=fixture(self.plan["main"][0],"main","test")
        row["accounting"]["between"]["gets"]+=1
        with self.assertRaises(x.Error):
            x.derive(records[1],row,"A001")

    def test_scientific_retry_is_rejected(self):
        t=self.plan["main"][0]
        self.save(*fixture(t,"main","first",miss=True))
        self.save(*fixture(t,"main","second"))
        with self.assertRaises(x.Error):
            x.export(self.root,self.dest)

    def test_technical_retry_is_kept(self):
        t=self.plan["main"][0]
        records,_=fixture(t,"main","first")
        records[1]["status"]="invalid"
        self.save(records[:2])
        retry,row=fixture(t,"main","second")
        retry[0]["retry_of"]=records[0]["attempt"]
        self.save(retry,row)
        out=x.export(self.root,self.dest)
        self.assertEqual(out["journal"]["main"]["invalid"],1)
        self.assertEqual(out["accepted"],1)

    def test_pilot_short_horizon_and_calibration(self):
        t=self.plan["main"][0]
        for stage in ("pilot","calibration"):
            records,row=fixture(t,stage,"test",miss=stage=="pilot")
            arm=x.derive(records[1],row,"A001")
            if stage=="pilot":
                self.assertEqual(arm["events"][0]["at_30s"],"unknown")
            else:
                self.assertEqual(arm["events"],[])

    def test_bootstrap_whole_pairs(self):
        self.assertEqual(x.bootstrap([(1,2)]*9,120),(None,None))
        self.assertEqual(x.bootstrap([(1,2)]*10,120),(1,2))


if __name__=="__main__":
    unittest.main()

