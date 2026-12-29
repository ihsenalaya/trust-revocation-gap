"""Miniature offline checks only. No campaign files are accessed."""
import json
import unittest

from tools import p5_extra as extra


def fixture():
    uniform, adaptive = extra.STRATEGIES
    goals=[]
    setup=dict(pairs_per_budget=2, observation_s=72, horizons_s=[5], artifacts=12, tolerance=.02)
    for pid,order in (("x",[uniform,adaptive]),("y",[adaptive,uniform])):
        design=dict(pair_id=pid,order=order,budget_cpm=120,duration_s=72)
        for idx,strategy in enumerate(order):
            goals.append(dict(id=pid+str(idx),exp="p5",pair=design,strategy=strategy))
    plan=dict(P5=setup,main=goals)
    attempts,arms,audits=[],[],[]
    for trial,ident,state,previous in (("x0","bad","invalid",None),("x0","u","ok","bad"),
                                       ("x1","a","ok",None),("y0","unpaired","ok",None)):
        goal=next(t for t in goals if t["id"]==trial)
        strategy=goal["strategy"]
        attempts.append(dict(stage="main",attempt=ident,trial=trial,retry_of=previous,status=state,
                             cell="P5/120/"+strategy))
        if state!="ok":
            continue
        meta=dict(attempt_id=ident,pair_id=trial[0],strategy=strategy,budget_cpm=120,requests=144)
        classes={}
        events=[]
        for cls in extra.CLASSES:
            events += [dict(slot=cls+str(i),put_matches=1) for i in range(4)]
            records=[dict(slot=cls+str(i),detected=True,gaps=2,over_tau=0,over_20=0,
                          last_gap_lower_bound=False) for i in range(4)]
            classes[cls]=dict(source_requests=48,records=records,over_tau=0,over_20=0,gaps=8,
                              censored=0,horizons={5:dict(yes=4,no=0,unknown=0)})
        arms.append(dict(**meta,classes=classes,collector_calls=144,discrepant_calls=0,
                         skipped=None,source_errors=0,retries=None,batches=0))
        audits.append(dict(**meta,stage="main",verified=True,duration_s=72,calls=144,
                           delta_calls_minus_requests=0,events=events,clock_offset_span_s=.07,
                           max_gap_s=.27,status_http_errors=0))
    budget=dict(planned_pairs=2,observed_pairs=1,unmatched=["y"],relative_gap=0,comparable_rates=False,
                source_cpm_by_strategy={s:120 for s in extra.STRATEGIES},
                pairs=[dict(pair_id="x",attempts=["u","a"])])
    analysis=dict(arms=arms,invalid=[],budgets={120:budget})
    counts=[dict(cell="P5/120/"+s,planned=2,launched=i+1,attempts=2,completed=i+1,
                 invalid_attempts=1-i,interrupted=0,unrun=1-i) for i,s in enumerate(extra.STRATEGIES)]
    return plan,attempts,analysis,audits,counts


class Denominators(unittest.TestCase):
    def test_partial_and_retry(self):
        plan,attempts,analysis,audits,counts=fixture()
        b=extra.audit(plan,attempts,json.loads(json.dumps(analysis)),audits,counts)["budgets"][120]
        self.assertEqual((b["matched"],b["completed_one"],b["completed_both"]),(1,1,1))
        self.assertFalse(b["comparable_rates"])
        a=b["arms"]["Adaptive"]
        self.assertEqual(a["classes_all"]["High"]["events"],8)
        self.assertEqual(a["classes_matched"]["High"]["events"],4)
        self.assertEqual(a["all_complete"]["retries"]["unknown_arms"],2)
        self.assertIsNone(a["all_complete"]["retries"]["total_in_known_arms"])
        self.assertEqual(b["arms"]["PeriodicUniform"]["invalid_attempts"],1)

    def test_uncertain_deadlines_and_starvation(self):
        args=fixture()
        cell=args[2]["arms"][0]["classes"]["Low"]
        cell["horizons"][5].update(yes=3,unknown=1)
        cell["records"][0]["last_gap_lower_bound"]=True
        cell["records"][1]["over_tau"]=1
        cell["over_tau"]=1
        b=extra.audit(*args)["budgets"][120]["arms"]["PeriodicUniform"]["classes_all"]["Low"]
        self.assertEqual(b["all_four_in_time"][5]["unknown"],1)
        self.assertEqual(b["any_gap_over_20s"]["unknown"],1)
        self.assertEqual(b["any_gap_over_tau"]["yes"],1)
        self.assertEqual(b["intervals"],8)

    def test_nondegenerate_extremes(self):
        self.assertAlmostEqual(extra.rate(["yes"]*30)["wilson95"][0],.8865,places=4)
        self.assertAlmostEqual(extra.rate(["no"]*30)["wilson95"][1],.1135,places=4)
        self.assertEqual(extra.rate([])["wilson95"],[None,None])

    def test_detect_mismatch(self):
        args=fixture()
        args[-1][0]["attempts"]=1
        with self.assertRaisesRegex(ValueError,"counts table"):
            extra.audit(*args)
        args=fixture()
        args[2]["budgets"][120]["pairs"][0]["attempts"].reverse()
        with self.assertRaisesRegex(ValueError,"wrong matched"):
            extra.audit(*args)


if __name__=="__main__":
    unittest.main()
