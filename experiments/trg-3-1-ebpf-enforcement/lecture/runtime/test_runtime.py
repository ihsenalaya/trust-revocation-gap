"""Données déterministes fabriquées. Aucun appel de terrain."""
from pathlib import Path
import io
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import replay
import collect

T=100*10**9
M=10**6
IMG="local/app@sha256:"+"e"*64


def fixture(stop=126_000):
    p=dict(run="t",backend="C",action="evict",namespace="trg31-protected",state="REVOKED",
           image=IMG,nodes=["a","b"],assessment_uid="ata",workload_uid="dep",generation=2,
           boot="boot",t0_lo=T-2*M,t0_hi=T,horizon_s=120,cap_s=130,initial=[dict(uid="u",cid="a"*64)])
    frames=[]
    for stream,node in (("api",""),("cri","a"),("cri","b"),("linux","a"),("linux","b")):
        for i,k in enumerate(range(-1000,stop+1,250),1):
            row=dict(run="t",stream=stream,node=node,boot="boot",seq=i,valid=True,lo=T+k*M,hi=T+(k+10)*M,items=[])
            if stream=="api":
                row.update(list_rv=str(i),workload_uid="dep",selector="target")
            for uid,n,active in (("u","a",k<=500),("v","b",3000<=k<=4000)):
                if not active or node and node!=n:
                    continue
                x=dict(uid=uid,name=uid,image=IMG)
                if stream=="api":
                    x.update(rs_uid="rs",rv=str(i),node=n,phase="Running",workload_uid="dep",target="target")
                else:
                    x.update(cid=n*64,container="app")
                if stream=="linux":
                    x.update(pod_cgroup=34,app_cgroup=36,procs=[dict(pid=10,start=13,ticks=i,role="pid1")])
                row["items"].append(x)
            frames.append(row)
    return dict(plan=p,frames=frames)


class Tests(unittest.TestCase):
    def invalid(self,d):
        with self.assertRaises((ValueError,TypeError,KeyError)):
            replay.replay(d)

    def test_responses(self):
        import service
        import test_verifier as sample
        from types import SimpleNamespace
        plan,logs,kernel,runtime=sample.fixture()
        files=sample.render(plan,logs,kernel,runtime)
        toy=SimpleNamespace(trusted=True,pins={"test":1},load=files.__getitem__)
        d=dict(plan=dict(plan,initial=[],boot="test",t0_lo=sample.T+sample.NS,t0_hi=sample.T+sample.NS),
               frames=[dict(stream="cri",node="node",items=[plan["peers"]["target"]])])
        with patch.object(service.v,"Bundle",return_value=toy):
            success=service.responses(d,None,None)
            self.assertTrue(success["paired_replies_after"]>0 and success["is_new_uid"])
            d["plan"]["run"]="foreign"
            with self.assertRaises(ValueError):
                service.responses(d,None,None)

    def test_return(self):
        r=replay.replay(fixture())
        self.assertTrue(r["horizon_covered"])
        self.assertFalse(r["right_censored"])
        self.assertEqual(r["linux_new_uid_after"],1)
        self.assertGreater(r["global_end"]["confirmed_hi"],r["initial"]["confirmed_hi"])
        self.assertEqual(len(r["streams"]["0"]["global_end"]["episodes"]),2)
        self.assertGreater(r["post_cpu_ticks"],0)
        self.assertEqual(r["network"],"unmeasured")

    def test_partial(self):
        r=replay.replay(fixture(10000))
        self.assertTrue(r["right_censored"])
        self.assertTrue(r["initial"]["confirmed"])
        self.assertFalse(r["horizon_covered"])

    def test_missing_coverage(self):
        d=fixture()
        d["frames"]=d["frames"][:-25]
        self.assertTrue(replay.replay(d)["right_censored"])

    def test_pid_reuse(self):
        d=fixture(5000)
        a=[x for x in d["frames"] if x["stream"]=="linux" and x["node"]=="a"]
        a[1]["items"][0]["procs"][0]["start"]=18
        self.invalid(d)

    def test_errors(self):
        for kind in ("uid","gap","scope","boot","clock","container","cpu","member","bad","lost","early"):
            with self.subTest(kind=kind):
                d=fixture(5000)
                linux=[x for x in d["frames"] if x["stream"]=="linux" and x["node"]=="a"]
                if kind=="uid":d["frames"][0]["items"][0]["workload_uid"]="different"
                if kind=="gap":linux[3]["seq"]+=1
                if kind=="scope":linux[2]["items"][0]["app_cgroup"]=77
                if kind=="boot":d["frames"][3]["boot"]="other"
                if kind=="clock":linux[1]["hi"]+=2*10**9
                if kind=="container":linux[1]["items"][0]["cid"]="f"*64
                if kind=="cpu":linux[3]["items"][0]["procs"][0]["ticks"]=0
                if kind=="member":linux[0]["items"][0]["procs"]=[]
                if kind=="bad":linux[2]["valid"]=False
                if kind=="lost":d["frames"]=[x for x in d["frames"] if x["node"]!="b"]
                if kind=="early":d["plan"]["horizon_s"]=90
                self.invalid(d)

    def test_admission(self):
        d=fixture(5000)
        x=dict(request_uid="q",namespace="trg31-protected",run="t",workload_uid="dep",operation="CREATE",
               allowed=False,image=IMG,lo=T+1,hi=T+5)
        d["admissions"]=[x]
        r=replay.replay(d)
        self.assertEqual(r["denied_after"],1)
        self.assertEqual(r["linux_new_uid_after"],1)
        d["admissions"].append(x)
        self.invalid(d)

    def test_reader(self):
        class Reader:
            def cat(self,path):
                if path.endswith("status"):
                    return "NSpid: 42 1"
                if path.endswith("stat"):
                    return "42 (app) S "+" ".join(map(str,range(1,21)))
                return "0::/a/b"
        got=collect.proc(Reader(),42,"/sys/fs/cgroup/a/b")
        self.assertEqual((got["start"],got["ticks"],got["role"]),(19,23,"pid1"))
        with self.assertRaises(ValueError):
            collect.proc(Reader(),42,"/sys/fs/cgroup/c/d")
        with self.assertRaises(AttributeError):
            collect.Reader(fixture(1000)["plan"],"a",None).cri()


if __name__=="__main__":
    unittest.main()
