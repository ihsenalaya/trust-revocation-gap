"""Software-only assertions. No API, registry, eBPF attachment or TCP endpoint."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import context,render,replay,diagnose
RUN="trg32-fresh-u-02"
DIGEST="sha256:"+"a"*64
PIN="d5651a29f820927f54a5e33d5e480d13467ba4087f2aee2a20ac4993cae843fa"
def fixtures():
    src,dst=[],[]
    for i in range(replay.SLOTS):
        t=1_000_000_000+replay.PERIOD*i
        end=t+replay.TIMEOUT
        sent=t+10
        raw=f"{RUN} in_keep {i} {sent} srv {end} 0\n"
        x=dict(event="probe",flow="in_keep",seq=i,scheduled_ns=t,deadline_ns=end,start_ns=t+1,
               sent_ns=sent,server="srv",source_epoch=0,write_lo_ns=sent+1,write_hi_ns=sent+10,
               write_size=len(raw),write_count=len(raw),write_ok=True,end_ns=sent+500,lo_ns=sent+800,
               status="ok",consumed_ns=sent+200,reply_ns=sent+150)
        x["tcp_after"]=dict(Begin=sent+510,End=sent+700,OK=True,Cookie=103,State=1,Backoff=0,
            Retries=0,RTOus=201000,Unacked=1,Retrans=0,TotalRetrans=i//4,NotSent=0,BytesAcked=i)
        r=dict(event="rx",flow="in_keep",seq=i,rx_ns=sent+30,decision_ns=sent+90,result="accepted")
        y=dict(event="keep_ack",flow="in_keep",seq=i,sent_ns=sent,reply_ns=x["reply_ns"],lo_ns=sent+220,result="accepted")
        src.extend([x,y])
        dst.append(r)
    return dict(client=src,target=dst)
def check(logs):
    return replay.evidence(logs,"in_keep",RUN,dict(active_hi_ns=2*10**9),dict(active_lo_ns=5*10**9,active_hi_ns=5*10**9+10000))[1]

class TestResume(unittest.TestCase):
    def test_build(self):
        with tempfile.TemporaryDirectory(dir=HERE) as folder:
            root=Path(folder)/"build"
            context.assemble(root)
            self.assertEqual(context.seal(root),PIN)
            go=(root/"continuous.go").read_text()
            self.assertEqual(go.count("connect(ip,"),1)
            self.assertNotIn("Setsockopt",go)
            self.assertEqual(go.count("io.WriteString("),1)
            self.assertIn("SetWriteDeadline",go)
            self.assertNotIn("SetReadDeadline",go)
            self.assertNotIn("trg31.o",[x.name for x in root.iterdir()])
            self.assertIn("go test -count=1",(root/"Dockerfile").read_text())
            self.assertIn("130 * time.Millisecond",(root/"leaf.go").read_text())

    def test_routing(self):
        for ns in "au":
            run=f"trg32-fresh-{ns}-02"
            files=render.emit(run,"aks-lab","demo.azurecr.io",DIGEST)
            doc=json.loads(files["pilot.json"])
            self.assertEqual(doc["ns"],"trg31-hc-"+ns)
            self.assertEqual(doc["leaf"],"demo.azurecr.io/trg/d32-fresh@"+DIGEST)
            parent=diagnose.parent("render.py").emit(run,"aks-lab","demo.azurecr.io",DIGEST)
            self.assertEqual(files["pilot.json"],parent["pilot.json"])
            if sys.platform=="linux":
                for script in ("run.sh","cleanup.sh"):
                    subprocess.run(["bash","-n"],input=files[script],text=True,check=True)
        for run,dig in ((RUN,diagnose.DIGEST),(RUN,"sha256:"+"0"*64),("trg32-fresh-u-01",DIGEST)):
            with self.assertRaises(ValueError):render.emit(run,"aks-lab","demo.azurecr.io",dig)

    def test_late_and_missing(self):
        v=fixtures()
        first=check(v)
        self.assertEqual(first["write_attempts"],80)
        self.assertEqual(first["complete_wholly_in_denial"],15)
        x,y=v["client"][42:44]
        y.update(reply_ns=x["deadline_ns"],event="late",lo_ns=x["deadline_ns"]+1)
        with self.assertRaises(ValueError):check(v)
        del x["consumed_ns"],x["reply_ns"]
        x.update(status="timeout",stage="read",end_ns=x["deadline_ns"],lo_ns=x["deadline_ns"]+4)
        x["tcp_after"].update(Begin=x["end_ns"]+1,End=x["end_ns"]+3)
        s=check(v)
        self.assertEqual(s["late_replies"],1)
        self.assertEqual(s["on_time_ok_after_release"],s["started_after_release"]-1)
        v["client"].pop()
        self.assertRaises(ValueError,check,v)
        z=fixtures()
        z["target"].pop()
        z["client"].pop()
        missing=z["client"][-1]
        del missing["consumed_ns"],missing["reply_ns"]
        missing.update(status="timeout",stage="read")
        self.assertEqual(check(z)["missing_replies"],1)

    def test_invalid(self):
        for k,bad in (("write_ok",False),("write_count",0),("write_lo_ns",1),
                      ("write_size",1),("deadline_ns",1),("consumed_ns",1),("seq",3)):
            v=fixtures()
            v["client"][2][k]=bad
            self.assertRaises(ValueError,check,v)
        for k,bad in (("OK",False),("Cookie",60),("RTOus",0),("TotalRetrans",0),
                      ("BytesAcked",0),("Begin",0)):
            v=fixtures()
            v["client"][20]["tcp_after"][k]=bad
            self.assertRaises(ValueError,check,v)
        v=fixtures()
        v["client"][3]["sent_ns"]+=1
        self.assertRaises(ValueError,check,v)

    def test_reference(self):
        if not ARGS.reference:self.skipTest("no private evidence supplied")
        q=diagnose.diagnose(ARGS.reference)
        self.assertFalse(q["application_rule_violation"])
        x=q["flows"]["in_keep"]
        self.assertEqual((x["first_seq"],x["first_pending_seq"]),(49,17))
        self.assertEqual(x["receive_minus_deadline_ns"],74268872)
        self.assertEqual(x["sent_to_receive_ns"],203198341)
        self.assertEqual((x["post_on_time"],x["post_slots"]),(30,31))
        for f in ("in_keep","out_keep"):
            a=q["flows"][f]
            self.assertEqual((a["written_under_local_deny"],a["pending_accepted"]),(29,0))
        self.assertRaises(ValueError,replay.check,{},diagnose.MANIFEST,diagnose.DIGEST)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--reference",type=Path)
    ARGS,tail=p.parse_known_args()
    unittest.main(argv=[sys.argv[0],*tail],verbosity=2)
