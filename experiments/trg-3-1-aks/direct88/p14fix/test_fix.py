"""Offline fixtures only, never persisted as campaign data."""
import gzip,json,sys
from pathlib import Path
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).parent.resolve()))
import audit as fx,fixlib
sys.path.insert(0,str(fixlib.PARENT))
import collect,render,replay,workload
audit=fx.base("audit")
from observer import pack, SECOND as S, PERIOD as P

def stamp(i):
    return [i,i,i]

def fixture():
    trial=object.__new__(collect.Trial)
    trial.key=collect.Ed25519PrivateKey.generate()
    trial.pub=collect.b64(trial.key.public_key().public_bytes(
        collect.serialization.Encoding.Raw,collect.serialization.PublicFormat.Raw))
    trial.lock=collect.threading.RLock()
    trial.log=lambda *a: None
    trial.latest=None
    t=130*S
    registry="test.invalid"
    trial.ref=registry+render.APP
    unit="p4-b01-default"
    case="fxdemo"
    plan=dict(unit=unit,attempt=case,nodes=["test-a","test-b"],registry=registry,
              scripts={name:"1"*64 for name in (*workload.FILES,"dual.py")},
              coverage_sha="76c01618f5ec49505b9accba4ce3d8e60745bc19")
    d=trial.data=dict(plan=plan,signed=[],access=[],operator=[],api=[],nodes={},uids=["deploy","ata"],
        binary="1"*64,t0=stamp(t),commit=stamp(t+30),controller_clock=[stamp(P*i) for i in range(601)])
    for i,kind in enumerate(("trusted","revoked")):
        x=t-(1-i)*S
        with patch.object(collect,"stamp",side_effect=[stamp(x+1),stamp(x+2)]):
            trial.sign(kind)
        d["access"].append([stamp(x+30),stamp(x+40),trial.latest["payload_sha256"]])
        d["operator"].append([stamp(x+500),json.dumps(dict(event="trg31_decision",backend="B",
            workloadUID="deploy",assessmentUID="ata",state=kind.upper(),image=trial.ref,mono_before_ns=x+100,
            mono_after_ns=x+300,utc_ns=x+200))])
    one=[dict(cid=f"c{i}",uid=f"u{i}",running=True,node="test-a",rs="rs",ready=True,
        deleting=False,restarts=0,inode=i+1,cgroup=f"podu{i}/c{i}",init=[1000+i,50],
        pod=f"p14-work-{i}",image=audit.CONFIG,inspected_image=audit.DIGEST,processes=[dict(role="pid1",pid=1000+i,ticks=50,state="S",namespace_pid=1,leaf=f"c{i}")]) for i in range(2)]
    for node in plan["nodes"]:
        offset=[[stamp(1),stamp(2),stamp(3)]]*12
        d["nodes"][node]=dict(ready=dict(boot=node,binary_sha256=audit.CRICTL,
            own_witness=dict(points=[[1,dict(state="Z")]])),frames=[],
            before=dict(clock=d["controller_clock"][:481],offset=offset),after=dict(offset=offset))
    for i in range(-24,68):
        when=t+i*P+100000
        live=i<1
        items=one if live else []
        d["api"].append(dict(a=stamp(when),b=stamp(when+100),items=items,desired=2 if live else 0,
            scale=None if live else "true",status="TRUSTED" if live else "REVOKED",action=None if live else "evict",
            applied=True))
        for node,n in d["nodes"].items():
            rows=items if node=="test-a" else []
            n["frames"].append(dict(seq=len(n["frames"]),cri=[stamp(when),stamp(when+500),rows,None],
                                  linux=[stamp(when+500),stamp(when+1000),rows,None]))
            n["after"]["count"]=len(n["frames"])
    plan.update(version=fixlib.STRATUM,baseline="old",baseline_raw_sha256=fixlib.baseline(unit),
                patch=fixlib.lock(),fixed_binary="1"*64,collector_image=registry+"/trg/p14fix@sha256:"+"2"*64,
                scripts={k:fixlib.sha(v.encode()) for k,v in fixlib.sources("1"*64).items()})
    d["instrument"]={"transport.jsonl":json.dumps(dict(method="PATCH",path="/deployments/p14-work",
             code=200,failed=False,start_ns=t+500,headers_ns=t+600))}
    d["fences"]=[]
    for i in [0,1]:
        event=dict(Event="trg31_scale_fence",Deployment="deploy",UTC=t+800+i*10000,Live=2*(1-i),
                   Ready=bool(i),Generation=3,Observed=i+2,Sets=[
                    dict(Desired=2*(1-i),UID="rs",RV="opaque",Generation=4,Observed=i+3)])
        d["fences"].append([stamp(t+25000),json.dumps(event)])
    return d


def copies(d):
    r=replay.evaluate(d)
    raw=gzip.compress(pack(d),mtime=0)
    return dict(zip(audit.FILES,(pack(dict(input=fixlib.sha(pack(d["plan"])),instance="2"*64)),raw,
                                  pack(dict(r,raw_sha256=audit.sha(raw))))))


def check(d):
    c=copies(d)
    return fx.verify(c,dict(c),"p4-b01-default","fxdemo","1"*64,"2"*64)


class Cases(unittest.TestCase):
    def test_wait(self):
        r=check(fixture())
        self.assertEqual((r["replacement_test"],r["rs_nonzero_samples"],r["eviction_calls"]),("PASS",1,0))
    def test_eviction_possible(self):
        d=fixture()
        evt=dict(method="POST",code=201,failed=False,path="/pods/p14-work-x/eviction",start_ns=130*S+50000)
        d["instrument"]["transport.jsonl"]+="\n"+json.dumps(evt)
        with self.assertRaisesRegex(ValueError,"evict-without-fence"):
            check(d)
        s=d["fences"][-1]
        s[1]=json.dumps(dict(json.loads(s[1]),Live=1))
        self.assertEqual(check(d)["accepted_evictions"],1)
    def test_lag(self):
        d=fixture()
        s=d["fences"][0]
        s[1]=json.dumps(dict(json.loads(s[1]),Ready=True))
        with self.assertRaisesRegex(ValueError,"early-evict"):
            check(d)
    def test_no_proof(self):
        d=fixture()
        d["fences"].pop()
        self.assertEqual(check(d)["replacement_test"],"INCONCLUSIVE")
    def test_new_pod_even_pending(self):
        d=fixture()
        d["api"][-1]["items"]=[dict(uid="unexpected",rs="rs",cid=None,running=False)]
        self.assertEqual(check(d)["replacement_test"],"FAIL")
    def test_false_identity(self):
        d=fixture()
        d["nodes"]["test-a"]["frames"][0]["linux"][2][0]["processes"][0]["ticks"]+=1
        with self.assertRaisesRegex(ValueError,"pid1"):
            check(d)
    def test_unrelated(self):
        with self.assertRaisesRegex(ValueError,"requires-verified-replacement"):
            fixlib.baseline("p3-01-20-1")
    def test_source_pins(self):
        d=fixture()
        d["plan"]["scripts"]["collect.py"]="b"*64
        with self.assertRaisesRegex(ValueError,"input"):
            check(d)
    def test_two_copies(self):
        a=copies(fixture())
        bad=dict(a)
        bad["raw.json.gz"]+=b"x"
        with self.assertRaisesRegex(ValueError,"backup"):
            fx.verify(a,bad,"p4-b01-default","fxdemo","1"*64,"2"*64)


if __name__=="__main__":
    unittest.main()

