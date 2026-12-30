"""Negative regressions for the independent reader. No live call or evidence write."""
import json, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import audit
from test_lease import inputs

def claims(i=0):
    name,pair,old,claim,ata,dep,key,time=inputs(i)
    def project(p):
        a,b=p["trg31-anchor-"+name],p["trg31-decision-"+name]
        rec=audit.decode(a["data"]["record"])
        rec["Binding"]["SpecHash"]="f"*64
        rec["Digest"]=audit.sha(audit.pack(claim["statement"]))
        a["data"]["record"]=json.dumps(rec)
        return dict(anchor=a,decision=b)
    first,second=project(old),project(pair)
    claim["payload_sha256"]=audit.sha(audit.pack(claim["statement"]))
    ata.update(observed=1,state="TRUSTED",action=None,source=[
        dict(type="ControlledEvidence",observed=True,state="TRUSTED",lastCheckedAt="T1",evidenceTimestamp="T0")])
    ata["condition"][0]["type"]="TRG31Applied"
    event=dict(state="TRUSTED",image=name,generation=2,assessmentUID=ata["uid"],workloadUID=dep["uid"],
               backend="B",utc_ns=time-8000000000)
    return [first,second,claim,event,ata,dep,key,time,time+300000000]

class IndependentTest(unittest.TestCase):
    def test_exact_ns(self):
        self.assertEqual(audit.exact("2026-01-02T03:04:05.000000001Z")-
                         audit.exact("2026-01-02T03:04:05Z"),1)
    def test_isolated_prefix(self):
        self.assertEqual(audit.tag(2,2),"d88p3fix/r02/a02/")
        self.assertEqual(audit.tag(1,1),"d88p3fix/r01/")
    def test_per_slot(self):
        for size in (40,80):
            self.assertTrue(all(audit.fix_anchor(*claims(i)) for i in range(size)))
    def test_deadline(self):
        args=claims()
        t=audit.fix_anchor(*args)
        args[-2]=t-505000001
        args[-1]=t-5000001
        self.assertEqual(t,audit.fix_anchor(*args))
        args[-2]+=1
        with self.assertRaisesRegex(audit.Reject,"expired"):audit.fix_anchor(*args)
        args[-2]-=1
        args[-1]+=1
        with self.assertRaisesRegex(audit.Reject,"expired"):audit.fix_anchor(*args)
    def test_corruption(self):
        for i,k,v in ((3,"workloadUID",""),(3,"state","REVOKED"),(3,"generation",3),
                       (4,"action","audit"),(4,"uid","other"),(5,"uid","other")):
            args=claims()
            args[i][k]=v
            with self.assertRaises(audit.Reject):audit.fix_anchor(*args)
    def test_no_write(self):
        for part in ("anchor","decision"):
            args=claims()
            args[1][part]["rv"]=args[0][part]["rv"]
            with self.assertRaisesRegex(audit.Reject,"grant_mutation"):audit.fix_anchor(*args)
    def test_wrong_payload(self):
        args=claims()
        args[2]["payload_sha256"]="0"*64
        with self.assertRaisesRegex(audit.Reject,"grant_digest"):audit.fix_anchor(*args)
    def test_no_prepared_order(self):
        doc={"variant":"aks-p3fix-lease-v1-api-grace0","preparation_io_limit":6,
             "require_lease_margin_ns":505000000,"fleet":{"targets":[]},
             "lineage":{"stimulus":{"workers":2}}}
        ops=[dict(event="trg31_multi_start",session="q")]
        for stage in ("request","drained","issued","appraised","pending","fenced","ready","released"):
            ops.append(dict(event="trg31_multi_prepare",phase=stage))
        with self.assertRaisesRegex(audit.Reject,"phase_shape"):audit.fix_metrics([],ops,{},2,doc,{},{},{})

if __name__=="__main__":unittest.main()
