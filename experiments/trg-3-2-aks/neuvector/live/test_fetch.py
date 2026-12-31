"""Offline transfer checks only. The injected reader never contacts a cluster or cloud."""
import base64,copy,io,os,re,shutil,subprocess,sys,tarfile,tempfile,unittest,uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fetch as F
import arm
from plan import pack,decode,sha

def uid():
    return str(uuid.uuid4())

def fixture(exit_code=3,small=False):
    doc=arm.project("nv32h-01-1",["aks-node0","aks-node1"],"example.azurecr.io",F.L.IMAGE,"qualification","test-local")
    j=uid()
    scope={k:uid() for k in F.ENV}
    state=dict(scope,scope=True,node=uid(),boot=uid(),exit=exit_code,
               stage="collected" if exit_code==0 else "control")
    files={"status.json":pack(state),"render.json":pack(doc),
           "created.jsonl":pack(dict(ns=doc["sys"],kind="ConfigMap",name=doc["run"],uid=j))+b"\n",
           "client.log":b"x"*(1 if small else 425000)}
    files["SHA256SUMS"]="".join(sha(data)+"  ./"+name+"\n" for name,data in files.items()).encode()
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w") as tar:
        for name,data in files.items():
            entry=tarfile.TarInfo(doc["run"]+"/"+name)
            entry.size=len(data)
            tar.addfile(entry,io.BytesIO(data))
    raw=stream.getvalue()
    text=base64.b64encode(raw).decode("ascii")
    n=(len(text)+F.LIMIT-1)//F.LIMIT
    parts=[dict(kind="trg32-private-tar",name=doc["run"]+"-"+j+"-archive-"+str(i),
                namespace=doc["sys"],uid=uid(),sha256=sha(raw),index=i,parts=n) for i in range(n)]
    msgs=[dict(part=p,rv="9",body=text[p["index"]*F.LIMIT:][:F.LIMIT]) for p in parts]
    logs=(text if small else "\n".join(pack(p).decode() for p in parts))
    return doc,scope,raw,parts,msgs,("info\n"+logs+"\nfinal-rc-"+str(exit_code)+"\n").encode()

class Fetch(unittest.TestCase):
    def setUp(self):
        self.doc,self.scope,self.raw,self.parts,self.msgs,self.logs=fixture()
        self.req,_,_=F.parse(self.logs,True,self.doc,self.scope)
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        d=Path(t.name)
        self.args=SimpleNamespace(case=d/"case.json",logs=d/"execute.private",receipt=None,out=d/"archive",
                    resource_group="unused",cluster="unused",subscription=None,resume=False)
        self.args.case.write_bytes(pack(self.doc))
        self.args.logs.write_bytes(self.logs)
        x=patch.dict(os.environ,{k:self.scope[f] for f,k in F.ENV.items()})
        x.start()
        self.addCleanup(x.stop)

    def test_dual(self):
        o=self.args
        receipt=F.get(o,lambda folder,i,*_:self.msgs[i])
        self.assertEqual(receipt["capture_exit"],3)
        self.assertEqual((o.out/"capture.tar").read_bytes(),self.raw)
        opts=SimpleNamespace(left=o.out/"a",right=o.out/"b",proof=o.out/"receipt.json",case=o.case,out=o.out/"dual.json")
        opts.left.write_bytes(self.raw)
        opts.right.write_bytes(self.raw+b"x")
        self.assertRaises(ValueError,F.dual,opts)
        self.assertRaises(ValueError,F.dual,SimpleNamespace(**dict(vars(opts),right=opts.left)))
        opts.right.write_bytes(self.raw)
        self.assertEqual(F.dual(opts),receipt)
        self.assertEqual(decode(opts.out.read_bytes())["sha256"],sha(self.raw))
        self.assertRaises(FileExistsError,F.dual,opts)

    def test_resume(self):
        o=self.args
        calls=[]
        def retrieve(folder,i,*_):
            calls.append(i)
            if i==1 and not o.resume:raise TimeoutError()
            return self.msgs[i]
        self.assertRaises(TimeoutError,F.get,o,retrieve)
        self.assertFalse((o.out/"receipt.json").exists())
        o.resume=True
        F.get(o,retrieve)
        self.assertEqual(calls,[0,1,1])
        o.logs.write_bytes(b"other\n"+self.logs)
        self.assertRaises(ValueError,F.get,o,retrieve)

    def test_small(self):
        doc,scope,raw,_,_,logs=fixture(exit_code=0,small=True)
        for log,mode in ((logs,True),(logs.decode().encode("utf-16"),True),
                         (pack(dict(exitCode=0,logs=logs.decode())),False)):
            req,rc,data=F.parse(log,mode,doc,scope)
            self.assertEqual(data,raw)
            self.assertEqual(F.proof(doc,req,rc,data,[])["stage"],"collected")

    def test_complete_ordered(self):
        p=self.parts
        for seq in (p[:1],p[::-1],[p[0],p[0]],[p[0],dict(p[1],uid=p[0]["uid"])],
                    [p[0],dict(p[1],sha256="0"*64)],[p[0],dict(p[1],namespace="default")],
                    [p[0],dict(p[1],name="foreign")]):
            self.assertRaises(ValueError,F.validate,seq,self.doc,self.scope)

    def test_receipt(self):
        for log in (self.logs+b"final-rc-3\n",self.logs[:-12],self.logs+b"truncated\n",b"final-rc-0\n"):
            self.assertRaises(ValueError,F.parse,log,True,self.doc,self.scope)
        self.assertRaises(ValueError,F.parse,pack(dict(logs=self.logs.decode(),exitCode=2)),False,self.doc,self.scope)

    def test_segment(self):
        p=self.parts[0]
        msg=self.msgs[0]
        for x in (dict(msg,part=self.parts[1]),dict(msg,rv=""),dict(msg,body=msg["body"][:-4]),
                  dict(msg,body="!"+msg["body"][1:]),dict(msg,part=dict(p,uid=uid()))):
            self.assertRaises(ValueError,F.read_part,x,p)

    def test_final(self):
        for kind in ("digest","cluster","case","journal","rc"):
            req=copy.deepcopy(self.req)
            doc=copy.deepcopy(self.doc)
            if kind=="cluster":req["scope"]["namespace"]=uid()
            if kind=="case":doc["phase"]="comparison"
            if kind=="journal":req["key"]=uid()
            if kind=="digest":req["parts"][0]["sha256"]="f"*64
            self.assertRaises(ValueError,F.proof,doc,req,0 if kind=="rc" else 3,self.raw,["1","2"])

    @unittest.skipUnless(shutil.which("jq"),"jq required")
    def test_jq_filters_in_isolation(self):
        src=(F.HERE/"pull.sh").read_text()
        filters=re.findall(r"\bjq -\w+ --argjson \w+ [^\n]+ '([^']+)'",src)
        self.assertEqual(len(filters),3)
        def run(k,doc,key,value):
            a=subprocess.run(["jq","-ce","--argjson",key,pack(value).decode(),filters[k]],input=pack(doc),capture_output=True)
            if a.returncode==4:return None
            self.assertEqual(a.returncode,0,a.stderr[:150])
            return decode(a.stdout)
        meta=run(0,self.req,"i",0)
        spaces=dict(zip(("kube-system","trg31-hc-a","trg31-hc-u"),self.scope.values()))
        ns=dict(items=[{"metadata":{"name":n,"uid":v}} for n,v in spaces.items()])
        self.assertTrue(run(1,ns,"meta",meta))
        p=self.parts[0]
        obj=dict(kind="ConfigMap",apiVersion="v1",immutable=True,metadata=dict(name=p["name"],namespace=p["namespace"],
                 uid=p["uid"],resourceVersion="9",labels={"trg32.io/link":self.doc["run"]},
                 annotations={"trg32.io/part":"0","trg32.io/parts":"2","trg32.io/archive-sha256":p["sha256"]}),
                 data=dict(part=self.msgs[0]["body"]))
        self.assertEqual(run(2,obj,"m",meta),self.msgs[0])
        for bad in (dict(obj,immutable=False),dict(obj,metadata=dict(obj["metadata"],uid=uid())),
                    dict(obj,metadata=dict(obj["metadata"],deletionTimestamp="now"))):
            self.assertIsNone(run(2,bad,"m",meta))

if __name__=="__main__":unittest.main()
