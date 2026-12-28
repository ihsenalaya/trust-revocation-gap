"""Synthetic-only tests for the historical reconstruction. No cluster or real journals."""
import unittest
from tools import p3_review as p3


def sample(end_ms, duration_ms=10, *, code=200, delta_ms=0, seq=1):
    def tick(t):
        return dict(mono_ns=t*1_000_000,utc_ns=(t+delta_ms+1_000_000)*1_000_000)
    return dict(seq=seq,start=tick(end_ms-duration_ms),end=tick(end_ms),
                status="OK",returncode=0,code=code)


class Sequences(unittest.TestCase):
    def test_return_cancels_streak_and_final_starts_over(self):
        rows=[sample(t) for t in (100,600,1110,1500,2000,2300,2800,3010)]
        first,last,gaps,returns=p3.absences(rows,[False]*3+[True]+[False]*4)
        self.assertEqual((gaps,returns),(0,1))
        self.assertEqual(first["stop"],"return")
        self.assertIs(first["confirmation"],rows[2])
        self.assertIs(last["confirmation"],rows[7])

    def test_one_second_is_last_start_minus_first_end(self):
        rows=[sample(t) for t in (100,700,1100,1110)]
        self.assertIsNone(p3.absences(rows[:3],[False]*3)[0])
        self.assertIs(p3.absences(rows,[False]*4)[0]["confirmation"],rows[-1])

    def test_exact_gap_is_permitted_but_larger_gap_invalidates(self):
        rows=[sample(t) for t in (100,850,1110,1861,2300)]
        first,last,gaps,returns=p3.absences(rows,[False]*5)
        self.assertEqual((gaps,returns),(1,0))
        self.assertIs(first["confirmation"],rows[2])
        self.assertEqual(first["stop"],"gap")
        self.assertIsNone(last["confirmation"])

    def test_missing_data_never_imply_absence(self):
        for kind in ("status","returncode","code","present"):
            rows=[sample(t) for t in (100,700,1110,1300,1600)]
            present=[False]*5
            if kind=="present":
                present[3]=None
            else:
                rows[3][kind]={"status":"UNKNOWN","returncode":1,"code":503}[kind]
            first,last,gaps,returns=p3.absences(rows,present)
            self.assertEqual((gaps,returns),(1,0))
            self.assertEqual(first["stop"],"unknown")
            self.assertIsNone(last["confirmation"])

    def test_order_and_denominator(self):
        with self.assertRaises(ValueError):
            p3.absences([sample(100),sample(99)],[False,False])
        with self.assertRaises(ValueError):
            p3.absences([sample(100)],[])

    def test_follow_start_end_and_utc_are_distinct(self):
        f=p3.follow(sample(4010,duration_ms=30,delta_ms=50),sample(1000))
        self.assertEqual(f,dict(mono_start_s=2.98,mono_end_s=3.01,utc_start_s=3.03,utc_end_s=3.06))
        self.assertFalse(f["mono_start_s"]>=3)
        self.assertTrue(f["mono_end_s"]>=3)

    def test_exact_identity_duplicate_and_nonzero_fail(self):
        row=sample(100)
        row["event_id"]="sample"
        with self.assertRaises(ValueError):
            p3.validate_sequence([row,row])
        row["seq"]=2
        with self.assertRaises(ValueError):
            p3.validate_sequence([row])

    def test_action_and_scale_need_all_fields(self):
        self.assertFalse(p3.action(dict(state="REVOKED",action=None)))
        self.assertFalse(p3.action(dict(state="TRUSTED",action="evict")))
        self.assertFalse(p3.scaled(dict(desired=0,marker=None)))
        self.assertFalse(p3.scaled(dict(desired=1,marker="true")))
        self.assertTrue(p3.scaled(dict(desired=0,marker="true")))


class Aggregation(unittest.TestCase):
    def test_unknowns_stay_in_launched_population(self):
        self.assertEqual(p3.bounds(363,320,1600),[363/1600,683/1600])
        self.assertEqual(p3.bounds(1280,320,1600),[.8,1])
        with self.assertRaises(ValueError):
            p3.bounds(941,320,1200)
        self.assertEqual(p3.count_at([dict(x=10),dict(x=None),dict(x=10.01)],"x",10),1)

    def test_whole_wave_bootstrap(self):
        self.assertIsNone(p3.bootstrap([1]*4,p3.mean,"test"))
        self.assertEqual(p3.bootstrap([.25]*5,p3.mean,"test"),[.25,.25])
        x=[0,1,2,3,4]
        self.assertEqual(p3.bootstrap(x,p3.median,"test"),p3.bootstrap(x,p3.median,"test"))

    def test_counter_reset_and_identity_drift(self):
        rows=[]
        for i in range(3):
            r=sample(100+i*10)
            r["result"]=dict(operator_identity="demo",controller_runtime_max_concurrent_reconciles=2,
                              process_resident_memory_bytes=1000,workqueue_depth=4,
                              workqueue_queue_duration_seconds_sum=11+4*i,
                              workqueue_queue_duration_seconds_count=300+2*i,
                              workqueue_work_duration_seconds_sum=8+2*i,
                              workqueue_work_duration_seconds_count=500+8*i)
            rows.append(r)
        evidence=[dict(position="start",mono_ns=1,identity="demo"),
                  dict(position="end",mono_ns=p3.NS,identity="demo")]
        entry=dict(status="ok",workers=2)
        out=p3.metrics(rows,evidence,entry)
        self.assertEqual((out["queue_mean_s"],out["work_mean_s"]),(2,.25))
        self.assertIsNone(out["client_wait_s"])
        rows[1]["result"]["workqueue_queue_duration_seconds_count"]=1
        with self.assertRaises(ValueError):
            p3.metrics(rows,evidence,entry)
        rows[1]["result"]["workqueue_queue_duration_seconds_count"]=302
        evidence[1]["identity"]="other"
        with self.assertRaises(ValueError):
            p3.metrics(rows,evidence,entry)


if __name__=="__main__":
    unittest.main()

