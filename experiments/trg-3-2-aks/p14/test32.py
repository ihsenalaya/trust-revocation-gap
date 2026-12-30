"""Only in-memory software fixtures. No cluster, cloud, container or public results."""
import copy, uuid
import argparse
import datetime
import json
from pathlib import Path
import sys
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

sys.path.insert(0,str(Path(__file__).parent.resolve()))
import audit32 as a
import render32 as r

CLUSTER=str(uuid.UUID(int=1))
NAMESPACE=str(uuid.UUID(int=2))
JOURNAL=str(uuid.UUID(int=3))


def prepare():
    lib,fx=r.parent(ROOT)
    sys.path.insert(0,str(lib.HERE))
    sample=r.module(lib.HERE/"test_fix.py","fixture_parent")
    d=sample.fixture()
    plan=d["plan"]
    plan.update(attempt="v32demo",version=r.STRATUM,prior=r.prior(lib,plan["unit"]),
                collector_image="test.invalid/trg/p1432@sha256:"+"2"*64,
                cluster_uid=CLUSTER,namespace_uid=NAMESPACE,build_inputs=r.context.materialize(ROOT,None),
                scripts={k:a.sha(v.encode()) for k,v in r.code(lib,"1"*64).items()})
    b64=sample.collect.b64
    key=Ed25519PrivateKey.generate()
    source=Ed25519PrivateKey.generate()
    pub=lambda k:b64(k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
    cfg=dict(ClusterUID=CLUSTER,NamespaceUID=NAMESPACE,Namespace="trg31-hc-u",Workload="p14-work",
             Image=d["signed"][0][2]["statement"]["subject"],Backend="B",JournalNamespace="trg31-hc-a",
             JournalName="p14-v32demo",JournalUID=JOURNAL,PublicKeyB64=pub(key),SourceKeyB64=pub(source))
    scope=a.sha(b"TRG32/scope/v1\n"+a.raw(cfg))
    d.update(scope32=cfg,bootstrap32="start",commits32=[])
    rv="start"
    stamp=sample.stamp
    def date(ns):
        dt=datetime.datetime.utcfromtimestamp(ns//a.NS)
        return dt.strftime("%Y-%m-%dT%H:%M:%S")+f".{ns%a.NS:09d}Z"
    for i,(_,_,signed) in enumerate(d["signed"],1):
        m=signed["statement"]
        t=m["version"]
        state=m["status"].upper()
        m.update(reason="TRG32/v1:"+scope+":ata:deploy:"+("grant" if i==1 else "revoke"))
        data=a.raw(m)
        signed.update(payload_sha256=a.sha(data),payload_b64=b64(data),signature_b64=b64(source.sign(data)),signing_key_b64=pub(source))
        d["access"][i-1][-1]=a.sha(data)
        op=d["operator"][i-1]
        op[1]=json.dumps(dict(json.loads(op[1]),generation=i))
        record=dict(Binding=dict(Backend="B",AssessmentUID="ata",WorkloadUID="deploy",Image=cfg["Image"],SpecHash="f"*64),
            Generation=i,Version=t,Issued=date(t),Decided=date(t+80),Expires=date(t+3*a.NS),Digest=a.sha(data),
            KeyPin=a.sha(a.raw(pub(source))),State=state,Action="" if i==1 else "evict")
        body=a.raw(record)
        envelope=dict(record=body.decode(),signature=b64(key.sign(b"TRG32/decision/v1\n"+scope.encode()+b"\n"+body)))
        d["commits32"].append([stamp(t+600),dict(event="trg32_journal_commit",scope_sha256=scope,generation=i,
          record_sha256=a.sha(body),data=envelope,previous_rv=rv,rv=str(i),uid=JOURNAL,pre=stamp(t+325),post=stamp(t+370))])
        rv=str(i)
    pubdata=dict(state="REVOKED",generation="2",assessmentUID="ata",workloadUID="deploy",backend="B",
                 image=cfg["Image"],decidedAt=record["Decided"],expiresAt=record["Expires"],operational="applied")
    d["terminal32"]=[dict(uid=JOURNAL,rv=rv,data=payload,before=stamp(t+10000+10*i),after=stamp(t+10005+10*i))
                     for i,payload in enumerate((envelope,dict(record=body.decode()),pubdata,envelope))]
    return sample,d


def check(sample,d):
    c=sample.copies(d)
    return a.verify(c,dict(c),"p4-b01-default","v32demo","1"*64,"2"*64,CLUSTER,NAMESPACE,ROOT)


class Checks(unittest.TestCase):
    def test_scoped(self):
        sample,d=prepare()
        out=check(sample,d)
        self.assertEqual((out["replacement_test"],out["commits_verified"]),("PASS",2))

    def test_lost_or_altered(self):
        sample,d=prepare()
        for case in ("sig","rv","scope","generation","missing","channel","barrier"):
            with self.subTest(case=case):
                x=copy.deepcopy(d)
                e=x["commits32"][-1][1]
                if case=="sig": e["data"]["signature"]="AAAA"
                if case=="rv": e["previous_rv"]="bad"
                if case=="scope": x["scope32"]["NamespaceUID"]=CLUSTER
                if case=="generation":e["generation"]=1
                if case=="missing":x["commits32"].pop()
                if case=="channel":x["terminal32"][2]["data"]["generation"]="3"
                if case=="barrier":x["fences"][0][1]=json.dumps(dict(json.loads(x["fences"][0][1]),Ready=True))
                with self.assertRaises((ValueError,InvalidSignature)):
                    check(sample,x)

    def test_replacement_retained(self):
        sample,d=prepare()
        d["api"][-1]["items"]=[dict(uid="unexpected",rs="rs",cid=None,running=False)]
        self.assertEqual(check(sample,d)["replacement_test"],"FAIL")

    def test_additional_lineage(self):
        lib,_=r.parent(ROOT)
        self.assertEqual(r.CASES,("p1-long-01","p1-long-02","p1-long-04",
             "p4-b01-default","p4-b05-sigterm","p1-long-05","p1-long-06","p1-long-07","p4-b11-grace0"))
        self.assertEqual(lib.baseline("p4-b11-grace0"),
                         "1384f54163018c99c81fe1c51b674e32b40aa63ffe451d38cf0de2074f11b673")
        for unit in r.NEW_CASES:
            self.assertIsNone(r.prior(lib,unit))
        original=lib.baseline
        try:
            lib.baseline=lambda unit:"0"*64
            for unit in r.NEW_CASES:
                with self.subTest(altered=unit), self.assertRaises(ValueError):
                    r.prior(lib,unit)
        finally:
            lib.baseline=original

    def test_nine_cases(self):
        for unit in r.CASES:
            with self.subTest(unit=unit):
                template=dict(metadata=dict(namespace="trg-q1"),status=dict(phase="Succeeded"),
                    spec=dict(serviceAccountName="q1-collector",containers=[dict(env=[dict(name=k,value=k) for k in
                    ("TRG_PRIMARY","TRG_SECONDARY","TRG_PRIMARY_CLIENT_ID","TRG_SECONDARY_CLIENT_ID","AZURE_TENANT_ID")])]))
                b=r.render(ROOT,"2"*64,"3"*64,CLUSTER,NAMESPACE,
                    ["--unit",unit,"--attempt","v32demo","--registry","trg31test.azurecr.io","--nodes","aks-one","aks-two"],
                    a.raw(template))["items"]
                self.assertEqual(len(b),16)
                self.assertEqual(b[:3],r.journal("p14-v32demo"))
                if unit=="p4-b11-grace0":
                    cfg,=[o for o in b if o["kind"]=="ConfigMap" and o["metadata"]["namespace"]=="trg-q1"]
                    plan=json.loads(cfg["data"]["input.json"])
                    self.assertEqual(plan["unit"],unit)
                    self.assertIsNone(plan["prior"])
                    self.assertEqual(plan["baseline_raw_sha256"],r.NEW_CASES[unit])
                    dep,=[o for o in b if o["kind"]=="Deployment"]
                    spec=dep["spec"]["template"]["spec"]
                    self.assertEqual(spec["terminationGracePeriodSeconds"],0)
                    self.assertEqual(spec["nodeSelector"],{"kubernetes.io/hostname":"aks-one"})
                    self.assertEqual(spec["containers"][0]["command"],["sleep","3600"])
                self.assertNotIn("TRG32_SEED_FD",json.dumps([o for o in b if o["kind"]=="Pod"]))


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,default=r.context.AKS)
    args,tail=p.parse_known_args()
    ROOT=args.aks_root
    unittest.main(argv=[sys.argv[0],*tail])

