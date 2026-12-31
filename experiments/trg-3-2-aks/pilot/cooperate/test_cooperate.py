"""Offline test cases. The optional parent run reads only pinned Fresh-2 archives."""
from pathlib import Path
import base64,hashlib,copy,json,tempfile,sys,types,unittest,os,subprocess
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import context,render,replay as p
DIGEST="sha256:2ba8d93a362fd7731e2a557a753e2b6a928ca5ff26ee6d7e1783659272c154f3"
PINS={"a":"dc11e0101adaa6ff950a0fa38f301cd8f718c11d8c98e4a92dc0b54bdee97d92",
      "u":"3ba8427a40780014368297385f1c8f3d61644f01214a28b93b88ef7b22ee388d"}
def run_parents(root):
    for suffix,pin in PINS.items():
        name="trg32-fresh-"+suffix+"-02"
        files=context.d.read(root/name/"verified"/name)
        r=p.A.check(files,pin,DIGEST)
        print(name,r["application"]["in_keep"]["started_after_release"]["in_time_success"])
        try:p.check(files,pin,DIGEST)
        except ValueError as exc:
            if str(exc)!="run":raise
        else:raise ValueError("wrong identity admitted")
class Tests(unittest.TestCase):
    def setUp(self):
        self.q=dict(run="unit",status="ok",seq=3,flow="in_new",server="target",source_epoch=0,
            scheduled_ns=100,start_ns=200,sent_ns=300,reply_ns=500,checked_ns=600,end_ns=700,deadline_ns=130000100)
        self.r=dict(result="accepted",generation=3,decision_ns=400,decision_boot_ns=400)
        self.apps=[dict(envelope={"Anchor":json.dumps({"Expires":"2026-01-01T00:00:00Z"})},generation=3,state="TRUSTED",
                     active_lo_ns=1,active_hi_ns=2,deadline_boot_ns=1000000,booking_boot_ns=1)]
        private=Ed25519PrivateKey.generate()
        self.pub=private.public_key()
        self.q["permit"]=dict(Run="unit",Flow="in_new",Server="target",Seq=3,Sent=300,Deadline=130000100,
                    Check=400,Epoch=3,Record=p.M.digest(self.apps[0]["envelope"]["Anchor"]))
        raw=("TRG32/app-ready/v3\n"+p.M.canonical(self.q["permit"])).encode()
        self.q["permit_hash"]=p.M.digest(raw)
        self.q["proof"]=base64.b64encode(private.sign(raw)).decode()
        self.k=dict(flow="in_keep",seq=3,scheduled_ns=100,start_ns=120,end_ns=1200,gate_utc_ns=800,gate_epoch=0,
             gate_hash=self.q["permit_hash"],gate_generation=3,gate_ns=800,gate_boot_ns=800,sent_ns=800,sent_boot_ns=800,
             status="ok",source_epoch=0,utc_ns=1300,lo_ns=1300,attempted=True)
    def verify(self):
        return p.verify_reply(self.pub,self.q,self.r,self.apps)
    def test_signed(self):
        self.assertIsNone(p.check_slot(self.k,self.q,self.verify(),self.apps))
        self.q["proof"]=base64.b64encode(bytes(64)).decode()
        with self.assertRaises(InvalidSignature):self.verify()
    def test_wrong_seq(self):
        self.q["seq"]+=1
        with self.assertRaises(ValueError):self.verify()
    def test_wrong_epoch(self):
        self.apps[0]["generation"]+=1
        with self.assertRaises(ValueError):self.verify()
    def test_missing_lease(self):
        self.apps[0]["deadline_boot_ns"]=200
        with self.assertRaises(ValueError):self.verify()
    def test_local(self):
        self.k.update(gate_hash="",gate_generation=0,local_reason="no_slot_permit",stage="application",
                  attempted=False,status="local_refusal",write_count=0)
        with self.assertRaises(ValueError):p.check_slot(self.k,self.q,None,self.apps)
        for k in ("sent_ns","sent_boot_ns","source_epoch"):del self.k[k]
        self.assertEqual(p.check_slot(self.k,self.q,None,self.apps),"no_slot_permit")
        with self.assertRaises(ValueError):p.check_slot(self.k,self.q,self.verify(),self.apps)
        self.k["status"]="timeout"
        with self.assertRaises(ValueError):p.check_slot(self.k,self.q,None,self.apps)
    def test_expired(self):
        with self.assertRaises(ValueError):p.check_slot(self.k,self.q,(3,800),self.apps)
    def test_no_credit_at_deadline(self):
        cutoff=self.k["scheduled_ns"]+p.TIMEOUT
        self.k.update(gate_ns=cutoff,gate_utc_ns=cutoff,end_ns=cutoff,lo_ns=cutoff,utc_ns=cutoff,sent_ns=cutoff)
        with self.assertRaises(ValueError):p.check_slot(self.k,self.q,self.verify(),self.apps)
    def test_render(self):
        f=render.emit("trg32-fresh-a-03","aks-unit","test.azurecr.io","sha256:"+"a"*64)
        self.assertIn("TARGET_ANCHOR",f["run.sh"])
        self.assertIn("WITNESS_KEY",f["run.sh"])
        self.assertEqual(set(f),{"cleanup.sh","run.sh","pilot.json"})
        with self.assertRaises(ValueError):render.emit("trg32-fresh-a-02","aks-unit","test.azurecr.io",DIGEST)
    def test_context(self):
        with tempfile.TemporaryDirectory(dir=HERE) as d:
            root=Path(d)/"sources"
            context.assemble(root)
            self.assertEqual(context.module("context.py").seal(root),
                      "fe47fdb90d0edb63e5af26afa2c760f12ba4846f4fef934d0cb40a6142333964")
            self.assertEqual((root/"continuous.go").read_text().count("connect(ip,"),1)
            self.assertEqual((root/"continuous.go").read_text().count("write2(c.c,"),1)
            if "--go" in sys.argv:
                (root/"trg31.o").touch()
                env=dict(os.environ,GOTELEMETRY="off",GOPROXY="off",CGO_ENABLED="0",GOWORK="off",GOTOOLCHAIN="local",
                 GOFLAGS="-mod=readonly",GOMAXPROCS="2")
                for args in (["go","vet","./..."],["go","test","-count=1","-v","./..."]):
                    subprocess.run(args,cwd=root,env=env,check=True)
if __name__=="__main__":
    if "--parents" in sys.argv:run_parents(Path(sys.argv[sys.argv.index("--parents")+1]))
    unittest.main(argv=[sys.argv[0]],verbosity=2)
