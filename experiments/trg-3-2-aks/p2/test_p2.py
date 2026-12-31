"""In-memory protocol fixtures only. No cluster, no acquisition, no published observations."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
import uuid
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import render
import replay as r

def dump(v):return (json.dumps(v,separators=(",",":"))+"\n").encode()
def uid(i):return str(uuid.UUID(int=i))
def stamp(x):return [x,1_800_000_000_000_000_000+x,x+100]
def pack(kind,rows):
    return b"".join(dump([kind,len(rows[i:i+16]),base64.b64encode(zlib.compress(dump(rows[i:i+16]))).decode()])
                    for i in range(0,len(rows),16))

def seal(files):
    table=b"".join(f"{r.sha(v)}  ./{k}\n".encode() for k,v in sorted(files.items()) if k!="SHA256SUMS")
    files["SHA256SUMS"]=table
    return r.sha(table)

def fixture():
    cfg=render.render("trg32-p2-00","aks-fixture-01","offline.azurecr.io")
    run=cfg["run"]
    files={"render.json":dump(cfg)}
    status=dict(boot=uid(90),namespace=uid(91),client_namespace=uid(92),cluster=uid(93),node=uid(94),
                scope=True,stage="collected",exit=0,render_sha256=r.sha(files["render.json"]))
    files["status.json"]=dump(status)
    p=copy.deepcopy(cfg["policy"])
    name=p["metadata"]["name"]
    p["metadata"].update(uid=uid(100),resourceVersion="100")
    files["create.json"]=files["reread.json"]=files["response.json"]=dump(p)
    files["delete.json"]=dump(dict(apiVersion="v1",kind="DeleteOptions",preconditions=dict(uid=uid(100),resourceVersion="100")))
    peers={}
    external={}
    clock=[("create_begin",5),("create_end",6),("delete_begin",67),("delete_end",68)]
    for i,role in enumerate(("target","witness","client"),1):
        m=cfg["pods"][role]["metadata"]
        args=[run,role,json.dumps(external) if role=="client" else "{}"]
        c=dict(name="http",restartCount=0,imageID=cfg["image"],state={"running":{"startedAt":"fixture"}},
               containerID="containerd://"+hashlib.sha256(role.encode()).hexdigest())
        k=dict(uid=uid(i),name=m["name"],rv="78")
        files[role+".create.json"]=dump(k)
        a=dict(**k,ip="10.1.1."+str(i),phase="Running",role=role,namespace=m["namespace"],labels=m["labels"],
               container=c,sa="workload",token=False,node=cfg["node"],args=args)
        peers[role]=a
        files[role+".start.json"]=dump(a)
        end=copy.deepcopy(a)
        end["phase"]="Succeeded"
        end["container"]["state"]={"terminated":{"exitCode":0}}
        files[role+".final.json"]=dump(end)
        if role!="client":external[role]=[a["ip"],a["uid"]]
    served={k:[] for k in peers}
    for i,role in enumerate(("client","witness","target"),1):
        a=peers[role]
        t0=r.SEC
        t1=(84+i)*r.SEC
        clock.append(("stop",t1//r.SEC))
        ev=["start",run,role,a["uid"],a["ip"],[uid(90),"time:[123]"],t0,
            external if role=="client" else {role:["127.0.0.1",a["uid"]]}]
        samples=[]
        for tick in range((t1-t0)//r.TICK):
            at=t0+tick*r.TICK+1_000_000
            row=[tick]
            for dest in (("target","witness") if role=="client" else (role,)):
                typ="health" if role!="client" else "client"
                tag=f"{run}/{dest}/{typ}/{tick}"
                lost=role=="client" and dest=="target" and 6*r.SEC<=at<68*r.SEC
                port=32000+tick
                mark="" if lost else r.sha((peers[dest]["uid"]+" "+tag+"\n").encode())[:32]
                row.append([*stamp(at),at+(r.LIMIT if lost else 1_000_000),port,"timeout" if lost else "ok",mark])
                if not lost:served[dest].append([tag,a["ip"] if role=="client" else "127.0.0.1",port,at+2000,at+3000,True])
            samples.append(row)
        files[role+".log"]=dump(ev)+dump(["baseline",7])+pack("samples",samples)+pack("served",served[role])+\
            dump(["end",len(samples),len(served[role]),True,stamp(t1+1_000_000)])
    files["markers.jsonl"]=b"".join(dump([op,peers[actor]["uid"],stamp(sec*r.SEC),stamp(sec*r.SEC+1000)])
        for (op,sec),actor in zip(clock,["client"]*5+["witness","target"]))
    files["peers.jsonl"]=files["policies.jsonl"]=b""
    for space in (r.A,r.U):
        files[space+".base.json"]=dump(dict(space=space,items=[],rv="91"))
        files[space+".changes.jsonl"]=b""
    for typ,rv in (("ADDED","100"),("DELETED","105")):
        files[r.A+".changes.jsonl"]+=dump(dict(type=typ,uid=uid(100),name=name,ns=r.A,rv=rv,spec=p["spec"]))
    for stage,rv in zip(r.STAGES,("91","101","102","103","106","107")):
        for space in (r.A,r.U):
            active=space==r.A and stage in ("active","middle","last")
            selection=[dict(uid=uid(100),rv="100",name=name,selector=p["spec"]["podSelector"],applies=True)] if active else []
            files["policies.jsonl"]+=dump(dict(stage=stage,namespace=space,rv=rv,others=[],selected=selection))
            group=[dict(role=role,name=o["name"],ip=o["ip"],rv="78",uid=o["uid"],container=o["container"]["containerID"])
                   for role,o in peers.items() if o["namespace"]==space]
            files["peers.jsonl"]+=dump(dict(stage=stage,namespace=space,seen=group))
    return files

class HTTPTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files=fixture()
    def test_intervention_without_kernel_attribution(self):
        f=self.files.copy()
        o=r.check(f,seal(f))
        self.assertEqual((o["verdict"],o["packet_rule_attribution"]),("OBSERVED","INCONCLUSIVE"))
        self.assertEqual(o["flows"]["target"]["window"],{"timeout":240})
        self.assertEqual(o["flows"]["witness"]["window"],{"ok":240})
        self.assertEqual(o["historical_units"],0)
    def test_tamper(self):
        f=self.files.copy()
        digest=seal(f)
        f["target.log"]+=b"\n"
        with self.assertRaisesRegex(r.Rejected,"member-digest"):r.check(f,digest)
    def test_selectors(self):
        labels={"scope":"ours"}
        self.assertTrue(r.matches({},labels))
        for op,values,hit in [("In",["ours"],True),("In",["others"],False),("NotIn",["ours"],False),
                              ("Exists",[],True),("DoesNotExist",[],False)]:
            s={"matchExpressions":[{"key":"scope","operator":op,"values":values}]}
            self.assertEqual(r.matches(s,labels),hit)
        self.assertTrue(r.matches({"matchExpressions":[dict(key="extra",operator="NotIn",values=["foreign"])]},labels))
    def test_ownership_and_evidence(self):
        cases=[
            ("delete.json",lambda o:o["preconditions"].update(uid=uid(66)),"delete-preconditions"),
            ("reread.json",lambda o:o["metadata"].update(resourceVersion="101"),"re-read-before-delete"),
            (r.U+".base.json",lambda o:o["items"].append(dict(uid=uid(33),rv="4",name="also",selector={},applies=False)),"other-applicable-policy"),
            ("client.final.json",lambda o:o["container"].update(restartCount=1),"runtime")]
        for name,change,reason in cases:
            f=self.files.copy()
            obj=r.parse(f[name])
            change(obj)
            f[name]=dump(obj)
            with self.assertRaisesRegex(r.Rejected,reason):r.check(f,seal(f))
    def test_gap_and_receipts(self):
        f=self.files.copy()
        f[r.A+".changes.jsonl"]=b""
        with self.assertRaisesRegex(r.Rejected,"policy-watch"):r.check(f,seal(f))
        f=self.files.copy()
        f["witness.log"]=b"".join(dump(x) for x in r.lines(f["witness.log"]) if x[0]!="served")
        with self.assertRaisesRegex(r.Rejected,"incomplete-log"):r.check(f,seal(f))
    def test_interrupted_and_disrupted(self):
        f=self.files.copy()
        d=r.parse(f["render.json"])
        peers=r.identities(f,d)
        t,stops=r.markers(f,peers,[])
        series=r.probes(f,peers,d,uid(90),stops,[])
        series["target"][45]["status"]="ok"
        self.assertEqual(r.reduce(series,t)["reason"],"NO_STABLE_SELECTIVE_LOSS")
        series["witness"][45]["status"]="timeout"
        self.assertEqual(r.reduce(series,t)["reason"],"CONTROL_DISRUPTED")
        del series["witness"][40]
        with self.assertRaisesRegex(r.Rejected,"cadence-gap"):r.reduce(series,t)
    def test_missing_success(self):
        f=self.files.copy()
        records=r.lines(f["target.log"])
        ix=next(i for i,row in enumerate(records) if row[0]=="served")
        served=r.chunk(records[ix])
        served[0][2]+=1
        records[ix]=r.parse(pack("served",served[:16]))
        f["target.log"]=b"".join(dump(row) for row in records)
        with self.assertRaisesRegex(r.Rejected,"server-route"):r.check(f,seal(f))

if __name__=="__main__":unittest.main()
