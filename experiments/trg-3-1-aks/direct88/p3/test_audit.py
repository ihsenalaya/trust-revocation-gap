"""Offline unit checks only. No cluster, fabricated acquisition or storage writes."""
import base64, gzip, hashlib, json, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import audit

def invalid_fragments():
    # Minimal envelope of an interrupted attempt. Not a fixture for acquisition.
    enc=audit.pack
    sha=audit.sha
    common=dict(id="p3-01-40-1",rank=1,attempt=1,started=[1,1,1],incident="",previous_sha256="")
    opening=enc(dict(common,schema="trg.aks.d88p3.opening/1",pins=dict(operator=audit.BINARY)))
    plan=enc(dict(rank=1,opening_sha256=sha(opening),pins=dict(operator=audit.BINARY),lineage=dict(id=common["id"])))
    clock=enc(dict(samples=[],count=0,span_ns=None,error="expected"))
    data={"clock.json":base64.b64encode(clock).decode(),"plan.json":base64.b64encode(plan).decode()}
    part=gzip.compress(enc(data),mtime=0)
    pins=[dict(bytes=len(part),name="archive.000.gz",sha256=sha(part))]
    body=enc(dict(common,schema="trg.aks.d88p3.result/1",complete=False,measurement_started=False,
                  error="expected",outcome="invalid",workers=1,size=40,parts=pins,archive_sha256=sha(part),
                  opening_sha256=sha(opening),clock_count=0,span_ns=None,plan_sha256=sha(plan)))
    cleanup=enc(dict(complete=False,result_sha256=sha(body),rank=1))
    return {"opening.json":opening,"plan.json":plan,"archive.000.gz":part,
            "result.json":body,"cleanup.json":cleanup}

def fragments(overrides=None):
    objs=invalid_fragments()
    def read(which,relative):
        assert relative.startswith("d88p3/r01/")
        key=relative.split("/")[-1]
        if which==1 and overrides and key in overrides:return overrides[key]
        return objs[key]
    return read

def sample(seconds,present=False):
    a=round(seconds*audit.S)
    return dict(start=[a-1,a-1,a-1],end=[a,a,a],data=dict(items={"x":[dict(uid="next")]} if present else {}))

class Checks(unittest.TestCase):
    def test_inventory(self):
        raw=Path(__file__).with_name("artifacts.json").read_bytes()
        self.assertEqual(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
                         "d5d7e16746bd6ec73d387776f35351ca16846427")
        for size,pin in audit.IMAGE_PINS.items():
            self.assertEqual(audit.sha(audit.pack(list(audit.decode(raw).values())[:size])),pin)
        for offset in (0,16):
            self.assertEqual(set(audit.ORDER[offset:offset+16]),{f"{n}-{k}" for n in (10,20,40,80) for k in (1,2,4,8)})
        source=Path(__file__).with_name("wave.py").read_text()
        self.assertIn('ORDER="'+' '.join(audit.ORDER)+'".split()',source)
    def test_backup_cannot_be_scientific(self):
        report=audit.validate_backup(fragments(),1)
        self.assertTrue(report["verified_backup"])
        self.assertFalse(report["scientific_replay"])
        self.assertFalse(report["measurement_started"])
        self.assertFalse(report["cleanup_reported"])
        with self.assertRaisesRegex(audit.Reject,"not_acquired"):audit.audit(fragments(),1)
    def test_other_binary(self):
        read=fragments()
        def unsafe(which,path):
            return read(which,path).replace(audit.BINARY.encode(),b"0"*64)
        with self.assertRaisesRegex(audit.Reject,"operator_pin"):audit.validate_backup(unsafe,1)
    def test_pair_adapter(self):
        a,b=invalid_fragments(),invalid_fragments()
        with self.assertRaisesRegex(audit.Reject,"not_acquired"):audit.verify(a,b,"p3-01-40-1")
        with self.assertRaisesRegex(audit.Reject,"pair"):audit.verify(a,a,"p3-01-40-1")
    def test_external_pin(self):
        with self.assertRaisesRegex(audit.Reject,"result_pin"):audit.validate_backup(fragments(),1,expected="0"*64)
    def test_every_copy(self):
        for name in invalid_fragments():
            with self.subTest(name=name),self.assertRaisesRegex(audit.Reject,"copies"):
                audit.validate_backup(fragments({name:b"unexpected"}),1)
    def test_gzip_members(self):
        raw=gzip.compress(b"{}",mtime=0)
        self.assertEqual(audit.unpack(raw),{})
        for corrupt in (raw[:-1],raw+b"x",raw+raw):
            with self.assertRaisesRegex(audit.Reject,"gzip_extent"):audit.unpack(corrupt)
    def test_json(self):
        for invalid in (b'{"v":1,"v":2}',b'[NaN]'):
            with self.assertRaises(audit.Reject):audit.decode(invalid)
    def test_tag(self):
        self.assertEqual(audit.tag(2,1),"d88p3/r02/")
        self.assertEqual(audit.tag(2,2),"d88p3/r02/a02/")
        for pair in ((0,1),(33,1),(True,1),(1,4)):
            with self.assertRaises(audit.Reject):audit.tag(*pair)
    def test_clock(self):
        ticks=[[1+i*250000000,100+i*250000000,1+i*250000000] for i in range(481)]
        ticks[-1][1]+=5000000
        args=dict(samples=ticks,pre_count=481,identity="x",threshold_ns=5000000,period_ns=250000000,span_ns=5000000,error=None)
        self.assertEqual(audit.clock_check(args,dict(identity="x")),(ticks[-1][0],ticks[-1][0]))
        ticks[-1][1]+=1
        args["span_ns"]+=1
        with self.assertRaisesRegex(audit.Reject,"clock_range"):audit.clock_check(args,dict(identity="x"))
        del ticks[2]
        with self.assertRaisesRegex(audit.Reject,"clock"):audit.clock_check(args,dict(identity="x"))
    def test_final_run_and_reappearance(self):
        rows=[sample(i/4) for i in range(1,7)]
        self.assertEqual(audit.absence(rows,"x","prior"),(250000000,1500000000,0,0,0))
        rows.append(sample(1.75,True))
        self.assertEqual(audit.absence(rows,"x","prior"),(250000000,None,0,1,1))
        rows.extend(sample(i/4) for i in range(8,14))
        self.assertEqual(audit.absence(rows,"x","prior"),(250000000,3250000000,0,1,1))
    def test_gap_boundary(self):
        rows=[sample(i/4) for i in range(1,7)]
        self.assertEqual(audit.absence(rows+[sample(2.25)],"x","old"),(250000000,1500000000,0,0,0))
        self.assertEqual(audit.absence(rows+[sample(2.250000001)],"x","old"),(250000000,None,1,0,0))
    def test_counter_reset(self):
        rows=[dict(kind="metrics",data=[f"process_cpu_seconds_total {v}","process_resident_memory_bytes 10"])
              for v in (1,2,3)]
        self.assertEqual(audit.cpu(rows),dict(cpu_seconds=2.,peak_rss=10.))
        with self.assertRaisesRegex(audit.Reject,"cpu_continuity"):audit.cpu(rows[::-1])
    def test_no_source(self):
        x=dict(state="REVOKED",observed=1,source=[],action="evict")
        self.assertFalse(audit.good(x,"REVOKED"))
        x["source"]=[dict(observed=True,type="ControlledEvidence",state="REVOKED",
                           lastCheckedAt="T1",evidenceTimestamp="T0")]
        self.assertTrue(audit.good(x,"REVOKED"))
        x["action"]="quarantine"
        self.assertFalse(audit.good(x,"REVOKED"))

if __name__=="__main__":unittest.main()
