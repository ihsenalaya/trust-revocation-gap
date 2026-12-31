"""Contrôles de filiation et de lacunes sur les tableaux réels, hors ligne."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import compare as c
import detail
import latency
import report

def tables(name):
    return {p.name:p.read_bytes() for p in (c.HERE/name).glob('*.csv')}

class Detail(unittest.TestCase):
    def test_strict(self):
        for run,base in [(9,33),(10,264),(11,332)]:
            summary,_,_=detail.get(run)
            self.assertEqual((summary['excluded_generation'],summary['confirmed'],summary['matched_committed']),(base,31,30))

    def test_missing_renewal(self):
        d=tables('D11')
        rows=c.tab(d['generations.csv'])
        for mutated in [rows[:-1],rows[:5]+rows[6:],[dict(rows[0],generation=332)]+rows[1:]]:
            d['generations.csv']=c.encode(mutated)
            self.assertRaises(ValueError,detail.validate,c.get(11),d)

    def test_closed(self):
        _,data,links=detail.get(11)
        a,b=[r for r in data if r['actor']=='target' and r['phase']=='matched']
        self.assertEqual((a['response_ok'],b['sent'],b['closed_closed']),(960,0,960))
        self.assertTrue(all(x['server_reason']=='timeout' and x['idle_lower_ns']>=4*c.NS for x in links))
        self.assertNotIn('de indét.',report.generate(11)['COMPARAISON.md'].decode())

    def test_quantiles(self):
        self.assertIsNone(latency.stats([])['median'])
        self.assertEqual(latency.stats(range(1,101)),dict(n=100,minimum=1,median=50,p95=95,p99=99,maximum=100))
        self.assertTrue(latency.intersects(dict(lo=1,hi=6),dict(lo=6,hi=7)))
        self.assertFalse(latency.intersects(dict(lo=1,hi=6),dict(lo=7,hi=8)))

    def test_measured(self):
        if not (c.HERE/'latency-A.csv').exists():self.skipTest('timings not released')
        rows=c.tab(latency.review(11))
        counts={(r['run'],r['metric']):r for r in rows}
        for n,timed,individual in [('C09',41,40),('C10',42,53),('C11',32,0)]:
            self.assertEqual(counts[n,'available_windows']['n'],timed)
            self.assertEqual(counts[n,'GET']['n'],individual)
        self.assertIsNone(counts['C11','GET']['median'])
        self.assertEqual(latency.review(11),(c.HERE/'latency-A.csv').read_bytes())

    def test_held_is_not_a_measure(self):
        if not (c.HERE/'latency-A.csv').exists():self.skipTest('timings not released')
        d=tables('T11')
        rows=c.tab(d['reads.csv'])
        held=next(r for r in rows if r['kind']=='held')
        held.update(lo=0,hi=0)
        d['reads.csv']=c.encode(rows)
        self.assertRaises(ValueError,latency.analyze,11,d)

if __name__=='__main__':unittest.main()
