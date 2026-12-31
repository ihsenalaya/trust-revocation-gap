"""In-memory reader tests only. No cluster, listener, files or experiment output."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import negative_review as R
S=10**9

class API:
    EPS=5_000_000
    @staticmethod
    def check(value,why):
        if not value: raise ValueError(why)
    @staticmethod
    def lines(blob):
        return [json.loads(b) for b in blob.splitlines()]

def stamp(t):
    return {"lo":t,"hi":t+5,"utc":t+S}

def fixture(mode="ebpf",patch=None):
    filtered=mode!="no-filter"
    health=[dict(flow="target_health",status="OK",start_utc_ns=t+S,start_mono_ns=t,end_mono_ns=t+800000,
                 seq=i,source_port=20000+i,scheduling_lag_ns=0)
            for i in range(320) for t in (i*S//4+10000000,)]
    target=[dict(event="identity",uid="fixture",boot="fixture")]
    if filtered:
        target.extend(dict(event="apply",generation=gen,state=state,active_lo_ns=t,active_hi_ns=t+1)
                      for t,gen,state in ((6*S,2,"REVOKED"),(67*S,3,"TRUSTED")))
        target.extend(dict(event="sample",generation=1+(i>=12)+(i>=134),counts=[{},{"Drops":i}],
                           lo_ns=i*S//2+2,hi_ns=i*S//2+8) for i in range(161))
    target.extend(dict(event="http",row=row) for row in health)
    extra=[]
    for i in range(80):
        a=health[i*4]["start_mono_ns"]
        deny=filtered and 6<=i<67
        extra.append(dict(seq=i,health_seq=4*i,uid="fixture",boot="fixture",run="test",health_port=20000+4*i,
                          generation=2,port=30000+i,registered_ns=a+20,deadline_boot_ns=a+180000000,
                          retire_ns=a+800020,before=stamp(a+30),issued=stamp(a+60),
                          after=stamp(a+(181000000 if deny else 120)),issued_boot_ns=a+70,
                          status="timeout" if deny else "connected"))
    if patch:patch(extra)
    encode=lambda item:json.dumps(item,separators=(",",":")).encode()+b"\n"
    active=b"".join(encode(r) for r in target)
    data=b"".join(encode(dict(local_negative=x)) for x in extra)
    files={"target.log":active,"target.full.log":active+data,"local-negative.jsonl":data}
    return R.evaluate(files,target,dict(run="test",contrast=dict(treatment=mode)),API)

class Review(unittest.TestCase):
    def test_paths(self):
        for mode in ("no-filter","ebpf","ebpf-networkpolicy"):
            self.assertEqual(fixture(mode)["verdict"],"PASS")
    def test_missing(self):
        self.assertEqual(fixture(patch=lambda x:x.pop())["verdict"],"INCONCLUSIVE")
    def test_violation_even_when_missing(self):
        def patch(x):
            x.pop()
            x[32]["status"]="connected"
        self.assertEqual(fixture(patch=patch)["verdict"],"FAIL")
    def test_collision(self):
        with self.assertRaises(ValueError):
            fixture(patch=lambda x:x[8].update(port=x[8]["health_port"]))
    def test_timing(self):
        def patch(x):
            for r in x:r["issued_boot_ns"]=r["deadline_boot_ns"]
        self.assertEqual(fixture(patch=patch)["verdict"],"INCONCLUSIVE")
    def test_wrong_boot(self):
        with self.assertRaises(ValueError):
            fixture(patch=lambda x:x[12].update(boot="other"))
    def test_wrong_order(self):
        with self.assertRaises(ValueError):
            fixture(patch=lambda x:x[24].update(seq=23))

if __name__=="__main__":unittest.main()