"""Small RQ5 regression tests. No campaign or network required."""
import unittest
import synthese as s


def wave(version,block,workers,convergence,first=True,rate=4):
    return dict(block=block,workers=workers,version=version,size=10,first=first,c10=rate,
                stratum=s.HISTORY if version.startswith("1.") else s.NEW,
                convergence_s=convergence,controller_cpu_s=1.,controller_rss_MiB=8,
                queue_mean_s=.4,work_mean_s=.2,observation_gaps_unconfirmed=0,
                c5=3,c30=8,c60=10)


class Check(unittest.TestCase):
    def test_pairing_excludes_mixed_versions_and_retries(self):
        waves=[wave("1.0",1,1,7),wave("1.1",1,8,2),
               wave("1.0",2,1,10),wave("1.0",2,8,9,False),
               wave("2.2",3,1,6),wave("2.2",3,8,4),
               wave("2.2",4,1,8),wave("2.2",4,8,5)]
        pairs=s.comparisons(waves)
        [r]=[x for x in pairs if x["size"]==10 and x["stratum"]==s.BOTH and x["metric"]=="convergence_s"]
        self.assertEqual((r["blocks"],r["excluded_cross_version_blocks"],r["n"]),("3 4","1",2))
        self.assertEqual(r["median"],-2.5)
        self.assertEqual(r["p_sign"],.5)
        self.assertEqual(len(s.selected(waves,s.BOTH,"slots")),8)
        self.assertEqual(len(s.selected(waves,s.BOTH)),7)

    def test_missing_and_censored_remain_distinct(self):
        w=wave("2.2",6,1,None)
        w.update(c60=9,observation_gaps_unconfirmed=1)
        last=list(s.horizons([w],10,2))[-1]
        self.assertEqual(last["rate"],.9)
        self.assertEqual(last["started_low"],.45)
        self.assertEqual(last["started_high"],1.)
        self.assertEqual(last["unknown"],11)
        self.assertIsNone(last["ci95_low"])
        self.assertIsNone(s.measure([w["convergence_s"]])["median"])

    def test_clustered_bootstrap(self):
        rows=[wave("1.0",1,1,4,rate=3),wave("1.0",2,1,5,rate=8)]
        r=list(s.horizons(rows,10,2))[1]
        self.assertEqual((r["ci95_low"],r["ci95_high"]),(.3,.8))
        self.assertEqual(r["rate"],.55)
        self.assertEqual(s.interval([]),(None,None))

    def test_sign_and_holm(self):
        self.assertEqual(s.sign_test([-1]*5+[0,0]),.0625)
        self.assertEqual(s.sign_test([0,0]),1.)
        comparisons=[dict(p_sign=.02),dict(p_sign=.01),dict(p_sign=.5)]
        s.holm(comparisons)
        self.assertEqual([x["p_holm"] for x in comparisons],[.04,.03,.5])

    def test_previous_regime_short_follow(self):
        w=wave("1.1",4,8,5)
        w.update(follow_all_3s=False)
        self.assertEqual(s.selected([w],s.HISTORY,"strict"),[])
        self.assertEqual(s.selected([w],s.HISTORY,"first"),[w])


if __name__=="__main__":
    unittest.main()
