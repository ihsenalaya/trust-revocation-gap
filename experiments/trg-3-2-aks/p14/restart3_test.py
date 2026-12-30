"""Offline clock lifecycle regressions. All observations here are test data in memory."""
import copy
import inspect
import json
from pathlib import Path
import sys
import threading
import time
import types
import unittest

HERE=Path(__file__).parent.resolve()
sys.path.insert(0,str(HERE))
import restart3 as rt
import restart2_test as second

ROOT=second.ROOT
tick=second.tick
S,MS=second.S,second.MS
fixture=types.ModuleType("restart3_fixture")
fixture.__file__=str(HERE/"restart2_test.py")
src=Path(fixture.__file__).read_text(encoding="utf-8").split("class Retry(")[0]
src=src.replace('CASE="v32restart02"','CASE="v32restart03"').replace("import restart2 as rt","import restart3 as rt")
src=src.replace("rt.V1_RAW,rt.V1_RESULT","rt.V2_RAW,rt.V2_RESULT")
exec(compile(src,"retry3_fixture","exec"),fixture.__dict__)


def trial(tail=True):
    sample,d,run=fixture.testcase()
    points=d["controller_clock"]
    points[-2][1]+=2174
    points[-1][1]+=2235
    p=points[:-1] if tail else points
    d["clock_join"]=dict(before=tick((149_800 if tail else 150_001)*MS),
        split=tick((149_810 if tail else 150_002)*MS),done=tick(150_010*MS),joined=tick(150_020*MS),
        alive=False,count=len(points),prefix_count=len(p),prefix_sha256=rt.sha(rt.v1.pack(p)),
        sha256=rt.sha(rt.v1.pack(points)),prefix_span_ns=2174 if tail else 2235,full_span_ns=2235)
    for i,x in enumerate(d["terminal32"]):
        x["before"]=tick(150_050*MS+2*i)
        x["after"]=tick(150_050*MS+2*i+1)
    return sample,d,run


def copies(sample,d):
    return fixture.fixture.archives(sample,d)


class Join(unittest.TestCase):
    def test_api_and_render(self):
        for f in ("render","receipt","verify","cleanup"):
            self.assertEqual(inspect.signature(getattr(rt,f)),inspect.signature(getattr(rt.v2,f)))
        with self.assertRaises(ValueError):
            rt.identity(rt.UNIT,rt.ATTEMPT,rt.IMAGE,rt.BINARY,"v32restart01")
        template=dict(metadata=dict(namespace="trg-q1"),status=dict(phase="Succeeded"),
             spec=dict(serviceAccountName="q1-collector",containers=[dict(env=[dict(name=x,value=x) for x in
             ("TRG_PRIMARY","TRG_SECONDARY","TRG_PRIMARY_CLIENT_ID","TRG_SECONDARY_CLIENT_ID","AZURE_TENANT_ID")])]))
        call=(ROOT,rt.IMAGE,rt.BINARY,second.first.oldtest.CLUSTER,second.first.oldtest.NAMESPACE,
              ["--unit",rt.UNIT,"--attempt",rt.ATTEMPT,"--retry-of",rt.PREVIOUS,
               "--registry","trg31test.azurecr.io","--nodes","aks-one","aks-two"],rt.v1.pack(template))
        before=rt.v1.render(*call)
        after=rt.render(*call)
        self.assertEqual(len(after["items"]),16)
        for old,new in zip(before["items"],after["items"]):
            if new["kind"]=="ConfigMap" and new["metadata"]["namespace"]=="trg-q1":
                data=new["data"]
                self.assertEqual({name for name in data if data[name]!=old["data"][name]},{"collect.py","input.json"})
                collector=data["collect.py"]
                self.assertLess(collector.index("join_clock(self)"),collector.index("return evaluate(data)"))
                plan=json.loads(data["input.json"])
                self.assertEqual(plan["scripts"],{f:rt.sha(v.encode()) for f,v in data.items() if f!="input.json"})
                self.assertEqual((plan["attempt"],plan["retry_of"],plan["version"]),
                                 (rt.ATTEMPT,rt.PREVIOUS,rt.STRATUM))
            else:
                self.assertEqual(old,new)

    def test_join_late_append_real_thread(self):
        # The append cannot occur until after the prefix stamp is captured.
        stamp=lambda:[time.monotonic_ns(),time.time_ns(),time.monotonic_ns()]
        frozen=threading.Event()
        t=types.SimpleNamespace(closing=threading.Event(),data={"controller_clock":[tick(1)]})
        def digest(raw):
            frozen.set()
            return rt.sha(raw)
        def worker():
            if t.closing.wait(2) and frozen.wait(2):
                t.data["controller_clock"].append(stamp())
                t.clock_done=stamp()
        env=dict(stamp=stamp,pack=rt.v1.pack,sha=digest,need=rt.need,
                 clocks=lambda data,final:[len(data["controller_clock"])])
        exec(rt.CLOCK,env)
        t.clock_task=threading.Thread(target=worker,daemon=True)
        t.clock_task.start()
        env["join_clock"](t)
        self.assertFalse(t.clock_task.is_alive())
        m=t.data["clock_join"]
        self.assertEqual((m["prefix_count"],m["count"],m["prefix_span_ns"],m["full_span_ns"]),(1,2,1,2))
        self.assertEqual(m["sha256"],rt.sha(rt.v1.pack(t.data["controller_clock"])))

    def test_whole_series(self):
        for tail in (False,True):
            sample,d,run=trial(tail)
            archives=copies(sample,d)
            out=rt.verify(*archives)
            self.assertEqual((out["restart_test"],out["clock_complete_span_ns"],out["clock_prefix_span_ns"],
                out["clock_tail_count"]),("PASS",2235,2174 if tail else 2235,int(tail)))
            self.assertEqual(out["predecessor_raw_sha256"],rt.V2_RAW)
            receipt=rt.receipt(*archives)
            receipt["uids"]=[second.first.oldtest.CLUSTER,second.first.oldtest.NAMESPACE]
            self.assertNotIn("record trg31-hc-a configmaps",rt.cleanup(receipt,ROOT))
            with self.assertRaises(ValueError):
                rt.v2.verify(*archives)

    def test_refuse_clock_change(self):
        sample,d,run=trial()
        for case in ("alive","changed","prefix","lost","time","full","truncated"):
            with self.subTest(case=case):
                x=copy.deepcopy(d)
                m=x["clock_join"]
                if case=="alive":m["alive"]=True
                if case=="changed":x["controller_clock"][490][1]+=1
                if case=="prefix":m["prefix_sha256"]="0"*64
                if case=="lost":x["controller_clock"].pop()
                if case=="time":m["joined"]=tick(155*S)
                if case=="full":m["full_span_ns"]=2174
                a=copies(sample,x)
                if case=="truncated":
                    result=json.loads(a[0]["result.json"])
                    result["clock_range_ns"][0]=2174
                    for c in a[:2]:c["result.json"]=rt.v1.pack(result)
                with self.assertRaises(ValueError):
                    rt.verify(*a)

    def test_v2_stays_separate(self):
        sample,d,run=second.testcase()
        a=second.fixture.archives(sample,d)
        self.assertEqual(rt.v2.verify(*a)["restart_test"],"PASS")
        with self.assertRaises(ValueError):
            rt.verify(*a)
        result=json.loads(a[0]["result.json"])
        result["clock_range_ns"][0]=2174
        for c in a[:2]:c["result.json"]=rt.v1.pack(result)
        with self.assertRaisesRegex(ValueError,"discordance"):
            rt.v2.verify(*a)


if __name__=="__main__":
    unittest.main(argv=[sys.argv[0],*second.first.tail])
