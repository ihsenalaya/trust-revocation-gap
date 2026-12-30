"""Offline admission predicates only. No cluster, calls, archive or measurement."""
import copy, json, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import lease as f

def inputs(i):
    n="pf-01-%02d"%i
    key="test"
    stamp=lambda t:f"2000-01-01T00:00:{t:02d}Z"
    claim=dict(statement=dict(issued_at=stamp(10),status="trusted",reason=f.REASON,
                 version=2,subject=n),server_committed_at=stamp(10),signing_key_b64=key,payload_sha256="b")
    ata=dict(uid="a"+n,condition=[dict(status="True",observedGeneration=1,message="generation=2 operational=applied")])
    dep=dict(uid="d"+n)
    binding=dict(Image=n,Backend="B",WorkloadUID=dep["uid"],AssessmentUID=ata["uid"])
    def pair(number):
        issued=stamp(8+number)
        anchor=dict(Binding=binding,Generation=number,Version=number,Issued=issued,
           Decided=stamp(11),Expires=stamp(20+number),Digest="b",State="TRUSTED",Action="",
           KeyPin=f.hashof(json.dumps(key).encode()))
        pub=dict(generation=str(number),state="TRUSTED",operational="applied",backend="B",
                 assessmentUID=ata["uid"],workloadUID=dep["uid"],image=n,
                 expiresAt=anchor["Expires"],decidedAt=anchor["Decided"])
        return {"trg31-anchor-"+n:dict(uid="x",rv=str(number),list_rv="1",data=dict(record=json.dumps(anchor))),
                "trg31-decision-"+n:dict(uid="y",rv=str(number),list_rv="1",data=pub)}
    return [n,pair(2),pair(1),claim,ata,dep,key,f.ns(stamp(20))]

class GrantTest(unittest.TestCase):
    def test_calendar(self):
        self.assertEqual(f.ns("2000-01-01T00:00:20.123456789Z")-f.ns("2000-01-01T00:00:20+00:00"),123456789)
        with self.assertRaises(ValueError):f.ns("2000-01-01T00:00:20+02:00")
    def test_both_sizes(self):
        for size in (40,80):
            self.assertEqual(sum(f.grant(*inputs(i))>0 for i in range(size)),size)
    def test_boundary(self):
        a=inputs(0)
        a[-1]=f.grant(*a)-f.MIN_START-f.CLOCK-1
        self.assertGreater(f.grant(*a),a[-1])
        a[-1]+=1
        with self.assertRaises(ValueError):f.grant(*a)
    def test_untrusted_or_changed(self):
        for k,bad in (("assessmentUID","a"),("operational","pending"),("state","REVOKED"),
                      ("generation","3"),("image","other"),("expiresAt","2000-01-01T00:00:59Z")):
            a=inputs(1)
            a[1]["trg31-decision-"+a[0]]["data"][k]=bad
            with self.assertRaises(ValueError):f.grant(*a)
    def test_same_version_or_old_claim(self):
        a=inputs(0)
        a[3]["statement"]["version"]=1
        with self.assertRaises(ValueError):f.grant(*a)
        a=inputs(1)
        a[4]["condition"][0]["message"]="generation=1 operational=applied"
        with self.assertRaises(ValueError):f.grant(*a)

if __name__=="__main__":unittest.main()
