"""Software-only checks. No cloud output."""
import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent.resolve()))
import deadline


def fixture(delay=59_000_000_000):
    def group(n,t,when,revoked):
        def obj(k):
            return dict(uid=k,rv="r2" if revoked else "r1",list_rv="L"+str(t),at=[when,when,when],
                data=dict(assessmentUID="a"+n,workloadUID="w"+n,image=n,backend="B",
                          generation="2" if revoked else "1",operational="applied",
                          state="REVOKED" if revoked else "TRUSTED"))
        return {k+n:obj(k+n) for k in ["trg31-anchor-","trg31-decision-"]}
    def row(seq,kind,when):
        return dict(seq=seq,kind=kind,start=[when-2]*3,end=[when]*3,
                    data={n:group(n,seq,when,seq>1) for n in "ab"})
    return [row(1,"channels",10),row(2,"barrier",25),
            *[dict(kind="revoke",data=dict(name=n,signed=dict(statement=dict(issued_at=100)))) for n in "ab"],
            row(5,"deadline32",100+delay),row(6,"channels",64_000_000_000)]


def run(rows):
    return deadline.assess(dict(size=2,convergence_complete=True,convergence_ns=50_000_000_000),rows,int)


class Check(unittest.TestCase):
    def test_deadline(self):
        self.assertTrue(run(fixture(59_995_000_000))["both_by_60_proven"])
        self.assertFalse(run(fixture(59_995_000_001))["both_by_60_proven"])

    def test_observation(self):
        for idx in ("missing","double","stale","uid","list","outside","binding"):
            r=fixture()
            x=r[-2]["data"]["a"]["trg31-decision-a"]
            if idx=="missing": del r[-2]
            if idx=="double": r.append(r[-2])
            if idx=="stale": x["data"]["generation"]="1"
            if idx=="uid": x["uid"]="other"
            if idx=="list": x["list_rv"]="other"
            if idx=="outside": x["at"]=[1]*3
            if idx=="binding": x["data"]["image"]="other"
            with self.subTest(idx=idx), self.assertRaises(ValueError):run(r)

    def test_late_update(self):
        for pos in (-1,-2):
            r=fixture()
            r[pos]["data"]["a"]["trg31-decision-a"]["data"]["operational"]="failed"
            out=run(r)
            self.assertFalse(out["both_by_60_proven"])
            self.assertEqual(out["channel_unchanged_to_end"],1)
        r=fixture()
        r[-1]["data"]["a"]["trg31-decision-a"]["rv"]="r3"
        self.assertFalse(run(r)["both_by_60_proven"])


if __name__=="__main__":
    unittest.main()
