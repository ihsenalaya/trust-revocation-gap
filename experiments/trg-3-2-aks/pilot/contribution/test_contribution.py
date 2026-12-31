"""Unit checks on the renderer and evidence predicates only. No cluster calls."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import replay as V
from replay import B, S, EPS

def build(mode="absent", run="nv32h-01-1", campaign="contrast-test"):
    return B.render(run,["aks-test-a","aks-test-b"],"test.azurecr.io",campaign,mode)

class Checks(unittest.TestCase):
    def test_render(self):
        for mode in ("absent","passive"):
            for slot,action in (("1","ebpf"),("2","no-filter")):
                files=build(mode,"nv32h-01-"+slot)
                doc=json.loads(files["case.json"])
                self.assertEqual(doc["contrast"]["treatment"],action)
                self.assertEqual(doc["contrast"]["id"],"contrast-test-01-"+slot)
                self.assertFalse(doc["contrast"]["counted"])
                self.assertEqual(doc["phase"],"qualification")
                self.assertTrue(doc["leaf"].endswith("@"+V.L.IMAGE))
                deployment,=[x for x in doc["setup"] if x["kind"]=="Deployment"]
                pod=deployment["spec"]["template"]["spec"]
                self.assertEqual(bool(pod.get("initContainers")),action=="ebpf")
                s=files["run.sh"].decode()
                self.assertEqual(V.sha(files["run.sh"]),doc["contrast"]["script_sha256"])
                subprocess.run(["bash","-n"],input=s,text=True,check=True)
                for item in ("bridge withdraw","bridge restore","issue renew"):
                    self.assertNotIn(item,s)
                self.assertEqual("watch_start no-nv" in s,mode=="absent")
                self.assertEqual("nv32-bridge" in s,mode=="passive")
                for item in ("bridge probe TRUSTED","ack_grant","trigger revoked","trigger trusted",
                             "deliver REVOKED","probe_watch","watch_filters","watchpod app"):
                    self.assertIn(item,s)

    def test_unrelated(self):
        for kwargs in (dict(mode="other"),dict(campaign="nv32"),dict(run="nv32h-04-2"),
                       dict(run="extra-01-1"),dict(run="nv32h-01-3")):
            with self.assertRaises(ValueError):build(**kwargs)

    def test_exclusivity(self):
        files={"no-nv.snapshot.json":V.pack(dict(items=[],metadata=dict(resourceVersion="12"))),
               "no-nv.events.jsonl":b"",
               "no-nv.window.json":V.pack(dict(begin=0,end=82*S))}
        def verify():
            return V.observer(files,dict(contrast=dict(observer="absent")),{},S,{},{},"cni")
        self.assertEqual(verify(),"absent")
        for key,bad in (("no-nv.events.jsonl",b'{"type":"ADDED"}\n'),
                        ("no-nv.window.json",b'{"begin":0,"end":3000000000}'),
                        ("task-restore.json",b'{}')):
            with self.subTest(key=key):
                old=files.get(key)
                files[key]=bad
                with self.assertRaises(ValueError):verify()
                if old is not None:files[key]=old
                else:del files[key]

    def test_no_filter_coverage(self):
        items=[dict(event="identity",elf=V.ELF)]+[
            dict(event="unfiltered",seq=i,utc_ns=i*S//2,no_local_actuator=True) for i in range(161)]
        def verify():
            return V.activate(items,{}, {},[],0,[],False)
        self.assertIsNone(verify()["activation_hi_ns"])
        items[-1]["no_local_actuator"]=False
        with self.assertRaises(ValueError):verify()
        items.pop()
        with self.assertRaises(ValueError):verify()

    def test_isolated_scope(self):
        space="trg31-hc-a"
        policy=dict(metadata=dict(namespace=space,name="hc-deny",uid="a"*36,resourceVersion="1"),
                    spec=V.P.HC_SPEC)
        scope=dict(items=[policy])
        self.assertEqual(len(V.P.hc_pin(scope,space)),1)
        scope["items"].append(policy)
        with self.assertRaises(ValueError):V.P.hc_pin(scope,space)
        scope["items"].pop()
        policy["spec"]=dict(V.P.HC_SPEC,podSelector={})
        with self.assertRaises(ValueError):V.P.hc_pin(scope,space)

    def test_activation_proof(self):
        target=dict(uid="target",container="ctr")
        proof=dict(record='{"Generation":1,"State":"REVOKED"}',signature="sample",
                   journal_uid="uid",journal_rv="1",anchor="w")
        grant=dict(UID="uid",RV="1",AnchorUID="anchor",Anchor="w",
                   Data=dict(record=proof["record"],signature="sample"))
        signed=dict(event="apply",envelope=dict(grant,TargetUID="target",
                    ContainerID="containerd://ctr",Again="1"),generation=1,group=3,state="REVOKED",
                    received_ns=2,active_lo_ns=3,active_hi_ns=4,lo_ns=5,hi_ns=5,utc_ns=5)
        rows=[dict(event="identity",elf=V.ELF),dict(event="guard",group=3,default_deny=True),signed]
        for i in range(161):
            counts=[dict(Pass=0,Drops=i,Syn=0,Payload=i,Other=0) for _ in (0,1)]
            rows.append(dict(event="sample",seq=i,generation=1,linked=True,lo_ns=10+i*S//2,
                             utc_ns=10+i*S//2,counts=counts))
        def verify():
            return V.activate(rows,target,{"generation-1.json":V.pack(grant)},[proof],10,
                              [dict(generation=1,utc_ns=1)],True)
        self.assertEqual(verify()["drop_delta"],320)
        for row,k,v in ((signed["envelope"],"TargetUID","other"),(signed,"group",9),
                         (rows[-1]["counts"][0],"Drops",0),(rows[-1],"linked",False)):
            old=row[k]
            row[k]=v
            with self.assertRaises(ValueError):verify()
            row[k]=old
        signed["state"]="TRUSTED"
        proof["record"]=grant["Data"]["record"]='{"Generation":1,"State":"TRUSTED"}'
        signed["deadline_boot_ns"]=200
        for row in rows[3:]:row["boot_ns"]=200
        with self.assertRaisesRegex(ValueError,"unexpected_expiry"):verify()

    def test_post_activation(self):
        source=Path(os.environ.get("TRG_TEST_AKS31",B.HERE.parents[2]/"trg-3-1-aks"))
        p2=V.R.reader(source)
        def judge(drop,received,first=6*S):
            events=[dict(utc_ns=t*S) for t in (5,65)]
            probes=[dict(flow="target",seq=i+23,event_id=i,status="TIMEOUT",
                         start_mono_ns=i*S//4, end_mono_ns=i*S//4+S//6,
                         start=[first+i*S//4],end=[first+i*S//4+S//6,first+i*S//4+S//5]) for i in range(6)]
            kernel=dict(activation_lo_ns=5*S,activation_hi_ns=5*S+EPS,
                        drop_delta=drop,deny_samples=4)
            return V.outcomes(dict(verdict="PASS"),probes,events,kernel,True,received,p2)["verdict"]
        self.assertEqual(judge(1,set()),"PASS")
        self.assertEqual(judge(0,set()),"INCONCLUSIVE")
        self.assertEqual(judge(None,set()),"INCONCLUSIVE")
        self.assertEqual(judge(1,{0}),"FAIL")  # peer received despite client timeout
        self.assertEqual(judge(1,{0},5*S+EPS),"PASS") # overlaps the change
        self.assertEqual(judge(1,set(),64*S),"INCONCLUSIVE")

    def test_pair(self):
        def read(n):
            d=json.loads(build(run="nv32h-01-"+str(n))["case.json"])
            row=dict(d["position"],verdict="PASS",target_during_ok=240*(n-1))
            row["arm"]=d["contrast"]["treatment"]
            return dict(row=row,ids={n},conditions="context",start=90*S*n)
        a,b=read(1),read(2)
        self.assertEqual(V.contrast(a,b)["target_success_difference_60s"],-240)
        for change in (dict(start=170*S),dict(ids={1}),dict(conditions="another")):
            with self.assertRaises(ValueError):V.contrast(a,dict(b,**change))
        with self.assertRaises(ValueError):V.contrast(b,a)
        b["row"]["verdict"]="FAIL"
        self.assertEqual(V.contrast(a,b)["observed_contrast"],"INCONCLUSIVE")

if __name__=="__main__":unittest.main()
