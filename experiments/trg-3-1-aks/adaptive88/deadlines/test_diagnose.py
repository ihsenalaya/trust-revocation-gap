import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent.resolve()))
from diagnose import classify
S=10**9


def case(dispatch=8*S,step=17,duration=1*S,end=92*S//10):
    a,b=1,2
    grants={a:(1,0),b:(step+1,step*S//2+2)}
    early=dict(dispatch_relative_ns=[0,5],dispatch=a,api_headers_union_ns=500000,
               source_duration_ns=1*S,wait_ns=20)
    late=dict(early,dispatch_relative_ns=[dispatch,dispatch+5],dispatch=b,source_duration_ns=duration)
    r=dict(previous=early,current=late,gap_ns=end,tau_ns=9*S,matched=True,priority="Low",
           origin_edge=False,end_edge=False)
    return classify(r,grants,120)


class Diagnostics(unittest.TestCase):
    def test_contrasts(self):
        for args,expected in [
                ({"dispatch":91*S//10},"dispatch"),
                ({"dispatch":9*S},"dispatch_uncertain"),
                ({"step":18},"grant"),
                ({},"http_start"),
                ({"duration":2*S},"completion")]:
            self.assertEqual(case(**args)["earliest_over_tau"],expected)

    def test_not_late(self):
        with self.assertRaises(ValueError):case(end=9*S)

    def test_no_grant(self):
        with self.assertRaises(ValueError):case(step=0)


if __name__=="__main__":unittest.main()
