"""Temporary Go-signed message tests, never a deployment or a measurement."""
from pathlib import Path
import tempfile
import json
import shutil
import unittest
import sys
import os
import subprocess
sys.path.insert(0,str(Path(__file__).resolve().parent))
import context
import both
import replay as p

class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp=tempfile.TemporaryDirectory(dir=context.HERE)
        cls.addClassCleanup(temp.cleanup)
        cls.dir=Path(temp.name)/"build"
        context.assemble(cls.dir)
        shutil.copyfile(context.HERE/"fixture_test.go",cls.dir/"fixture_test.go")
        subprocess.run(["go","test","-count=1","-run","^TestFixture$","."],cwd=cls.dir,
                    env=dict(os.environ,SIGN_FOR_TEST="1",GOPROXY="off",GOWORK="off",GOFLAGS="-mod=readonly"),check=True)
        cls.logs=(cls.dir/"fixtures.json").read_bytes()
    def setUp(self):
        self.trace=p.load(self.logs)
        self.r=self.trace["journal"][1]["data"]["R"]
        self.root=self.dir.parent/"archive"
        self.root.mkdir()
        self.addCleanup(shutil.rmtree,self.root)
    def pin(self):
        man=self.root/"SHA256SUMS"
        man.write_bytes("".join(p.sha(x.read_bytes())+"  ./"+x.name+"\n" for x in sorted(self.root.iterdir()) if x!=man).encode())
        return p.sha(man.read_bytes())
    def archive(self):
        r=self.r
        self.digest=r["Image"].split("@")[1]
        cfg=p.render.render(r["Run"],"aks-unit","lab.azurecr.io",self.digest)
        def put(name,obj):(self.root/name).write_bytes(p.raw(obj)+b"\n")
        (self.root/"render.json").write_bytes(p.render.dump(cfg))
        put("status.json",dict(stage="sealed",exit=0,scope=True,namespace=r["NS"],journal_namespace=r["JournalNS"],
                                cluster=r["Cluster"],boot=r["Boot"],node=r["Node"]))
        put("roster.json",r)
        for i,k in enumerate(p.ROLES):
            ident=r[k.title()]
            (self.root/(k+".log")).write_bytes(b"".join(p.raw(v)+b"\n" for v in self.trace[k]))
            put(k+".intro.json",self.trace[k][0]["data"])
            pod=cfg[k];meta=pod["metadata"]
            meta.update(uid=ident["UID"],ownerReferences=None,deletionTimestamp=None)
            put(k+".created.json",dict(name=meta["name"],namespace=meta["namespace"],uid=meta["uid"],rv="1"))
            pod["spec"]["nodeName"]=cfg["node"]
            if k!="journal":
                a=r["Journal"]
                for e in pod["spec"]["containers"][0]["env"]:
                    if e.get("value")=="PENDING":
                        e["value"]=dict(SOURCE_KEY=r["Source"],AUTHORITY_KEY=a["Key"],AUTHORITY_UID=a["UID"],AUTHORITY_IP=a["IP"])[e["name"]]
            for ext,phase in (("start","Running"),("id","Succeeded")):
                pod["status"]=dict(phase=phase,podIP=ident["IP"],containerStatuses=[dict(name=k,imageID=r["Image"],
                    containerID="containerd://"+str(i)*64,restartCount=0,state={"terminated":{"exitCode":0}} if ext=="id" else {"running":{}})])
                put(k+"."+ext+".json",pod)
        return self.pin()
    def test_signed_context(self):
        pin=self.archive()
        result=p.check_bundle(self.root,pin,self.digest)
        self.assertEqual(len(result["observations"]),4)
        self.assertFalse(result["issues"])
        (self.root/"client.log").write_bytes(b"")
        with self.assertRaises(ValueError):p.check_bundle(self.root,pin,self.digest)
        with self.assertRaises(ValueError):p.check_bundle(self.root,self.pin(),self.digest)
    def test_same_node(self):
        pin=self.archive()
        result=p.check_bundle(self.root,pin,self.digest)
        with self.assertRaisesRegex(ValueError,"two_nodes"):both.combine(result,result)
    def test_clock(self):
        self.trace["client"][6]["stamp"]["UTC"]+=p.SLACK
        with self.assertRaises(ValueError):p.check_bundle(self.root,self.archive(),self.digest)
    def test_reconnection(self):
        self.trace["target"][10]["data"]["Sent"]["Wire"]["Cookie"]+=1
        with self.assertRaisesRegex(ValueError,"reconnection"):p.tcp(self.r,self.trace)
    def test_forgery(self):
        for role,side in (("client","Sent"),("target","Received")):
            self.trace[role][10]["data"][side]["Reply"]["Receipt"]["Verdicts"][0]="accepted"
        with self.assertRaises(Exception):p.tcp(self.r,self.trace)
    def test_missing_head(self):
        self.trace["journal"][5]["data"]=self.trace["journal"][2]["data"]
        with self.assertRaises(ValueError):p.tcp(self.r,self.trace)
    def test_expiry(self):
        self.trace["target"][10]["data"]["Received"]["Done"]["UTC"]+=12*10**9
        with self.assertRaisesRegex(ValueError,"expired_lease"):p.tcp(self.r,self.trace)
if __name__=="__main__":unittest.main()
