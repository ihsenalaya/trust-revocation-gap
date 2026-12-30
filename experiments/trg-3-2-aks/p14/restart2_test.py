"""Offline regression fixtures only. No cluster, cloud, command or network access."""
import copy
import inspect
import json
from pathlib import Path
import sys
import types
import unittest

HERE=Path(__file__).parent.resolve()
sys.path.insert(0,str(HERE))
import restart2 as rt
import restart_test as first

ROOT=first.ROOT
S=10**9
MS=10**6
tick=lambda t:[t]*3

# Reuse the published synthetic fixtures with an isolated retry identity.
fixture=types.ModuleType("restart2_fixture")
fixture.__file__=str(HERE/"restart_test.py")
src=Path(fixture.__file__).read_text(encoding="utf-8").replace('CASE="v32restart01"','CASE="v32restart02"')
exec(compile(src,"restart2_fixture","exec"),fixture.__dict__)


def testcase():
    sample,d,key=fixture.setup()
    lib,_=rt.r.parent(ROOT)
    d["plan"].update(version=rt.STRATUM,retry_of=rt.PREVIOUS,
                     scripts={n:rt.sha(v.encode()) for n,v in rt.code(lib,rt.BINARY).items()})
    run=fixture.points(d,key)
    run["previous"]=[rt.PREVIOUS,rt.V1_RAW,rt.V1_RESULT]
    initial=run["requests"][0]
    for i,base in enumerate((158*S,160*S+900*MS),2):
        req=copy.deepcopy(initial)
        req.update(seq=i,write=tick(base+15),sent=tick(base+16))
        req["begin"].update(before=tick(base),after=tick(base+10))
        req["end"].update(before=tick(base+20),after=tick(base+30))
        run["requests"].append(req)
        run["events"].append([tick(base+200),dict(run["events"][0][1],UTC=base+90)])
    records=[json.loads(line) for line in run["instrument"]["transport.jsonl"].splitlines()]
    for idx,(_,event) in enumerate(run["events"]):
        t=event["UTC"]
        records.append(dict(records[2],start_ns=t+10*MS,headers_ns=t+20*MS))
        run["stale"].append([tick(t+50*MS),rt.sha(str(idx).encode())])
    for seq,row in enumerate(records,1):
        row.update(sequence=seq,start_clock_mono_ns=row["start_ns"],headers_clock_mono_ns=row["headers_ns"])
    raw="".join(json.dumps(row)+"\n" for row in records)
    run["instrument"]["transport.jsonl"]=raw
    run["quiet"]=[dict(before=tick(at),after=tick(at+20),cycle=4,count=10,journal_seq=10,
                       sha256=rt.sha(raw.encode())) for at in (160*S+970*MS,161*S+300*MS)]
    run["final"].update(before=tick(161*S+400*MS),after=tick(161*S+401*MS))
    run["second_stop"].update(before=tick(161*S+500*MS),after=tick(161*S+501*MS))
    return sample,d,run


class Retry(unittest.TestCase):
    def test_scoped_overlay(self):
        for f in ("render","verify","receipt","cleanup"):
            self.assertEqual(inspect.signature(getattr(rt,f)),inspect.signature(getattr(rt.v1,f)))
        self.assertNotEqual(rt.STRATUM,rt.v1.STRATUM)
        for attempt,prior in [(rt.PREVIOUS,None),(rt.ATTEMPT,None),("v32restart03",rt.ATTEMPT)]:
            with self.assertRaises(ValueError):
                rt.identity(rt.UNIT,attempt,rt.IMAGE,rt.BINARY,prior)
        template=dict(metadata=dict(namespace="trg-q1"),status=dict(phase="Succeeded"),
             spec=dict(serviceAccountName="q1-collector",containers=[dict(env=[dict(name=x,value=x) for x in
             ("TRG_PRIMARY","TRG_SECONDARY","TRG_PRIMARY_CLIENT_ID","TRG_SECONDARY_CLIENT_ID","AZURE_TENANT_ID")])]))
        call=(ROOT,rt.IMAGE,rt.BINARY,first.oldtest.CLUSTER,first.oldtest.NAMESPACE,
              ["--unit",rt.UNIT,"--attempt",rt.ATTEMPT,"--retry-of",rt.PREVIOUS,
               "--registry","trg31test.azurecr.io","--nodes","aks-one","aks-two"],rt.v1.pack(template))
        before=rt.v1.render(*call)
        after=rt.render(*call)
        self.assertEqual(len(after["items"]),16)
        for old,new in zip(before["items"],after["items"]):
            if new["kind"]=="ConfigMap" and new["metadata"]["namespace"]=="trg-q1":
                data=new["data"]
                self.assertEqual({name for name in data if data[name]!=old["data"][name]},{"collect.py","input.json"})
                self.assertIn("if not restart_quiet(t,len(records))",data["collect.py"])
                plan=json.loads(data["input.json"])
                self.assertEqual(plan["scripts"],{f:rt.sha(v.encode()) for f,v in data.items() if f!="input.json"})
                self.assertEqual((plan["attempt"],plan["retry_of"],plan["version"]),
                                 (rt.ATTEMPT,rt.PREVIOUS,rt.STRATUM))
            else:
                self.assertEqual(old,new)

    def test_verified_and_cleanup(self):
        sample,d,run=testcase()
        a=fixture.archives(sample,d)
        out=rt.verify(*a)
        self.assertEqual((out["restart_test"],out["completed_loops"],out["last_journal_seq"]),("PASS",4,10))
        receipt=rt.receipt(*a)
        self.assertTrue(receipt["two_equal"])
        # The fixture has symbolic Deployment/ATA identifiers. The real cleanup
        # requires Kubernetes UIDs even after a valid backup.
        with self.assertRaises(ValueError):
            rt.cleanup(receipt,ROOT)
        receipt["uids"]=[first.oldtest.CLUSTER,first.oldtest.NAMESPACE]
        cleanup=rt.cleanup(receipt,ROOT)
        self.assertIn("record trg31-hc-a rolebindings",cleanup)
        self.assertNotIn("record trg31-hc-a configmaps",cleanup)
        with self.assertRaises(ValueError):
            rt.v1.verify(*a)
        old,x,key=first.setup()
        first.points(x,key)
        self.assertEqual(rt.v1.verify(*first.archives(old,x))["restart_test"],"PASS")
        with self.assertRaises(ValueError):
            rt.verify(*first.archives(old,x))

    def test_cancelled_get_still_fails(self):
        sample,d,run=testcase()
        t=run["second_stop"]["before"][0]
        record=dict(path="/apis/apps/v1/namespaces/trg31-hc-u/deployments/p14-work",method="GET",
             sequence=11,failed=True,code=0,start_ns=t-12_682_000,headers_ns=t+129_000,
             start_clock_mono_ns=t-12_682_000,headers_clock_mono_ns=t+129_000)
        run["instrument"]["transport.jsonl"]+=json.dumps(record)+"\n"
        out=rt.verify(*fixture.archives(sample,d))
        self.assertEqual((out["restart_test"],out["restart_reason"]),("INCONCLUSIVE","operator-read"))
        run["snapshots"][-1]["assessment"]["state"]="TRUSTED"
        self.assertEqual(rt.verify(*fixture.archives(sample,d))["restart_test"],"FAIL")

    def test_closed_interval(self):
        sample,d,run=testcase()
        for case in ("age","gap","nonce","sequence","journal","no_marker","before_fence","late_http","link"):
            with self.subTest(case=case):
                x=copy.deepcopy(d)
                y=x["restart32"]
                if case=="age": y["second_stop"]["before"]=tick(y["stale"][-1][0][0]+rt.STOP_MAX+1)
                if case=="gap": y["quiet"][1]["before"]=tick(y["quiet"][0]["after"][2]+rt.QUIET-1)
                if case=="nonce": y["quiet"][1]["sha256"]="1"*64
                if case=="sequence":y["quiet"][0]["journal_seq"]=1
                if case=="journal":y["instrument"]["transport.jsonl"]=y["instrument"]["transport.jsonl"].replace(
                         "configmaps/p14-v32restart02","configmaps/foreign")
                if case=="no_marker":y["stale"].pop()
                if case=="before_fence": y["stale"][-1][0]=tick(y["events"][-1][1]["UTC"]-1)
                if case=="late_http":y["instrument"]["transport.jsonl"]+='{"sequence":11,"method":"GET",'+(
                    '"path":"/api/v1","start_clock_mono_ns":1,"headers_clock_mono_ns":170000000000}'+"\n")
                if case=="link":y["previous"][-1]="0"*64
                with self.assertRaises(ValueError):
                    rt.quiet_proof(x)

    def test_runtime_requires_quiet(self):
        _,_,run=testcase()
        raw=run["instrument"]["transport.jsonl"].encode()
        journal="/api/v1/namespaces/trg31-hc-a/configmaps/p14-"+rt.ATTEMPT
        class Memory:
            def __truediv__(self,p):return self
            def is_file(self):return True
            def read_bytes(self):return self.raw
        stream=Memory()
        target=types.SimpleNamespace(jpath=journal,data=dict(restart32=run),check=lambda:None)
        for event in ("steady","late","changed","incomplete","prior","missing"):
            with self.subTest(event=event):
                stream.raw=raw
                now=[run["stale"][-1][0][0]+(610 if event=="late" else 10)*MS]
                def snapshot(t):
                    if event=="changed":stream.raw+=b'{"method":"GET","path":"/api/v1","headers_clock_mono_ns":1}\n'
                    if event=="incomplete":stream.raw+=b"{"
                if event=="prior":stream.raw=raw.replace(journal.encode(),b"/foreign")
                if event=="missing":run["stale"].pop()
                g=dict(ROOT=stream,stamp=lambda:tick(now[0]),sha=rt.sha,now=lambda:now[0],
                       wait=lambda end:now.__setitem__(0,end),restart_snapshot=snapshot,
                       RESTART_QUIET_NS=rt.QUIET,json=json)
                exec(rt.PROBE,g)
                self.assertEqual(g["restart_quiet"](target,4),event=="steady")


if __name__=="__main__":
    unittest.main(argv=[sys.argv[0],*first.tail])
