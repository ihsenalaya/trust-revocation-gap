"""Offline checks only. No Pod, signature material or experiment is generated."""
import ast, hashlib, sys, unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import audit, transition
sys.path.insert(1,str(HERE.parent/"p3fix"))
import mount

class EntryTests(unittest.TestCase):
    def test_only_primary_ranks(self):
        for rank in range(3,33):
            transition.entrance(rank,2 if rank==3 else 1,"c"*64)
            self.assertEqual(audit.tag(rank,1),f"d88p3v2/r{rank:02d}/")
        for r in (0,1,2,33):
            with self.assertRaises(ValueError):transition.entrance(r,1,"d"*64)
            with self.assertRaises(ValueError):audit.tag(r,1)
    def test_required_transition(self):
        for invalid in ("","0"*64,"not-a-pin",transition.R01,transition.INCIDENT):
            with self.assertRaises(ValueError):transition.entrance(3,2,invalid)
        for t in (0,1,3):
            with self.assertRaises(ValueError):transition.entrance(3,t,"d"*64)
        self.assertEqual(transition.INCIDENT,audit.INCIDENT)
        self.assertEqual(transition.R01,audit.PRIOR)
    def test_no_single_or_absent_copy(self):
        import importlib.util
        filename=HERE.parent/"p3"/"audit.py"
        self.assertEqual(hashlib.sha256(filename.read_bytes()).hexdigest(),transition.PREAUDIT)
        spec=importlib.util.spec_from_file_location("preaudit_case",filename)
        original=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(original)
        calls=[]
        def missing(replica,path):
            calls.append((replica,path))
            return b"unusable" if replica==0 else None
        with self.assertRaisesRegex(ValueError,"copies"):
            transition.evidence(missing,original,"c"*64)
        self.assertEqual(calls,[(0,"d88p3/r02/result.json"),(1,"d88p3/r02/result.json")])
    def test_pins_cannot_be_substituted(self):
        d=dict(schema="trg.aks.p3.transition/1",previous="d88p3/r02/a02",attempt=2,
               previous_sha256="b"*64,incident_sha256=audit.INCIDENT,predecessor_sha256=audit.PRIOR,
               archive_sha256="c"*64,cleanup_sha256="d"*64)
        def validate(detail,rank=3,trial=2):
            x=dict(transition=detail,prior_attempt=trial,previous_sha256="b"*64)
            audit.check_transition(dict(rank=rank),x,x,x)
        validate(d)
        for k,bad in (("previous","d88p3fix/r02"),("attempt",1),("incident_sha256","x"),
                      ("previous_sha256",audit.PRIOR),("archive_sha256",""),("cleanup_sha256",None)):
            with self.assertRaises((ValueError,TypeError)):validate(dict(d,**{k:bad}))
        with self.assertRaises(ValueError):validate(d,4)
        with self.assertRaises(ValueError):validate(d,3,1)
        validate(None,4,1)
    def test_frozen_engine(self):
        dd2f=mount.wave((HERE.parent/"p3"/"wave.py").read_text())
        v2=transition.adapt(dd2f)
        compile(v2,"wave.py","exec")
        def body(source,name):
            cls,=[x for x in ast.parse(source).body if getattr(x,"name",None)=="Wave"]
            fn,=[x for x in cls.body if getattr(x,"name",None)==name]
            return ast.dump(fn,include_attributes=False)
        for name in ("measure","initial_state","snapshot","acquire","observe","renew","cleanup"):
            self.assertEqual(body(v2,name),body(dd2f,name))
        self.assertIn('if rank>3:paired(rank-1,prior_attempt,prior,rows,False)',v2)
        self.assertIn('paired(rank,attempt-1,incident,rows,True,prior)',v2)
        self.assertIn('need(3<=first<=last<=min(first+2,32),"range")',v2)
        self.assertIn('PREFIX="d88p3v2"',v2)
        self.assertNotIn("d88p3fix",v2)
        self.assertEqual(transition.BIN,audit.BINARY)
        self.assertIn("@"+audit.IMAGE,(HERE/"Dockerfile").read_text())

if __name__=="__main__":unittest.main()
