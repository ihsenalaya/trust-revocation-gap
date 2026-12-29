#!/usr/bin/env python3
"""Azure only, source import by hash from private GPv2. No SCM, no user profile."""
import io,tarfile,datetime,email.utils,hashlib,http.client,json,os,pathlib,re,ssl,subprocess,sys,time,urllib.parse
def need(ok):
    if not ok: raise ValueError("unverified")
def identity():
    c=http.client.HTTPConnection("169.254.169.254",80,timeout=8)
    q=urllib.parse.urlencode(dict(resource="https://storage.azure.com/",client_id=os.environ["AZURE_CLIENT_ID"],**{"api-version":"2018-02-01"}))
    c.request("GET","/metadata/identity/oauth2/token?"+q,headers={"Metadata":"true"})
    r=c.getresponse()
    need(r.status==200)
    return json.loads(r.read(65536))["access_token"]
def read(sha):
    need(re.fullmatch("[0-9a-f]{64}",sha))
    c=http.client.HTTPSConnection(os.environ["TRG_PRIMARY"]+".blob.core.windows.net",timeout=12,context=ssl.create_default_context())
    c.request("GET","/source/sha256/"+sha,headers={"Authorization":"Bearer "+token,
              "x-ms-version":"2023-11-03","x-ms-date":email.utils.formatdate(usegmt=True)})
    r=c.getresponse()
    if r.status!=200:raise RuntimeError("GET "+str(r.status))
    b=r.read(205000000)
    need(hashlib.sha256(b).hexdigest()==sha)
    return b
os.umask(0o077)
stage="identity"
try:
    for i in range(12):
        try:token=identity();break
        except Exception:
            if i==11:raise
            time.sleep(3)
    stage="source"
    root=pathlib.Path("/opt/trg")
    root.mkdir(exist_ok=False,parents=True)
    src=os.environ["SOURCE_SHA"]
    for path,h in json.loads(read(src)).items():
        need(re.fullmatch(r"[a-z0-9]+(/[A-Za-z0-9_][A-Za-z0-9_.-]*)+",path))
        p=root/path
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(read(h))
    sys.path.insert(0,str(root/"storage"))
    import blob
    a,b,_=blob.stores("aci")
    run=os.environ["RUN"]
    def seal(name,data):
        h=hashlib.sha256(data).hexdigest()
        k="checks/"+run+"/"+name
        for copy in (a,b):
            copy.put(k,data)
            need(copy.get(k)==data)
        return h
    def extract(h,suffix,exe):
        with tarfile.open(fileobj=io.BytesIO(read(h)),mode="r:gz") as t:
            match=[m for m in t if m.isfile() and m.name.split("/")[-1]==suffix]
            need(len(match)==1)
            exe.write_bytes(t.extractfile(match[0]).read())
            exe.chmod(0o700)
    rec={"source":src,"job":run,"scope":"software","steps":{}}
    def tool(name,args,allowed=(0,)):
        global stage
        stage=name
        q=subprocess.run(args,cwd=root,capture_output=True,timeout=60)
        out=(q.stdout+q.stderr).decode(errors="replace")
        print("KY_STEP",name,q.returncode,out.strip().replace("\n"," ")[:380],flush=True)
        rec["steps"][name]=[q.returncode,hashlib.sha256(out.encode()).hexdigest()]
        need(q.returncode in allowed)
        return out
    def seal(name,data):
        for copy in (a,b):
            copy.put("checks/"+run+"/"+name,data)
            need(copy.get("checks/"+run+"/"+name)==data)
    try:
        stage="flux"
        pathlib.Path("/tmp/flux.yaml").write_bytes(read("428a968ef6b2bcb3c2b9b99ec03add8cf2384374c2df3fedb2e8c32e3c8fc374"))
        tool("flux-tests",["python3","-I","-B","gitops/test_render.py"])
        tool("flux-render",["python3","-I","-B","gitops/render.py","bootstrap","--release","/tmp/flux.yaml","--channels","controller,green","/tmp/render"])
        stage="chart"
        chart=read("55961392dc0821eb367323f0e9585c061dd4407ef7ada921bd56ea1642c2a301")
        with tarfile.open(fileobj=io.BytesIO(chart)) as tg:
            need(b"v1.20.0" in tg.extractfile("kyverno/Chart.yaml").read())
        stage="node"
        extract("219a152ea859861d75adea578bdec3dce8143853c13c5187f40c40e77b0143b2","node",pathlib.Path("/tmp/node"))
        tool("node",["/tmp/node","--version"])
        tool("ky-tests",["/tmp/node","kyverno/test.cjs"])
        order=tool("ky-plan",["/tmp/node","kyverno/order.cjs"])
        need(len(order.splitlines())==34)
        seal("ky-plan.jsonl",order.encode())
        stage="kyverno"
        extract("06b8f3ca7b5626473be8fb4d343ad54ab84e317142766f72420e7d44b80942e2","kyverno",pathlib.Path("/tmp/kyverno"))
        tool("cli",["/tmp/kyverno","version"])
        # These fixtures never leave the validation job. Only test the image/label binding.
        js='''let {generate,manifests}=require("./kyverno/policies.cjs"), id=0;
        const registry="testtest.azurecr.io",images={};
        for(let x of ["blue","green","proxy","backend","gate"])images[x]=registry+"/trg/"+x+"@sha256:"+(manifests[x]||"a".repeat(64));
        const uid=()=>"00000000-0000-4000-8000-"+String(++id).padStart(12,"0");
        const b=()=>({uid:uid(),workloadUID:uid(),assessmentUID:uid(),minGen:1});
        const policies=generate({images,arm:"K4",registry,port:8443,servicePort:443,run:"fixture",binding:{blue:b(),green:b()},publicKey:"-----BEGIN PUBLIC KEY-----\\nYWJj\\n-----END PUBLIC KEY-----"});
        const p=policies.items.find(x=>x.metadata.name==="trg31-binding");
        delete p.spec.matchConstraints.namespaceSelector;
        require("fs").writeFileSync("/tmp/binding.yaml",JSON.stringify(p));'''
        tool("fixture",["/tmp/node","-e",js])
        for case,img in [("match","green@sha256:5c2a1b6c03c4d18ecf14685d21a32bf6763a022f6f8cc07e9578f6cd5eca6180"),("tag","green:latest"),("swapped","blue@sha256:14b086caae811a1cb3cae9b6c316042c157c6bbde046f1fc7a5297012a2c92bb")]:
            pod=dict(apiVersion="v1",kind="Pod",metadata=dict(namespace="trg31-bg",name="demo",labels={"trg31.io/target":"green"}),spec=dict(serviceAccountName="green",containers=[dict(name="controller",image="testtest.azurecr.io/trg/"+img)]))
            pathlib.Path("/tmp/test.yaml").write_text(json.dumps(pod))
            log=tool(case,["/tmp/kyverno","apply","/tmp/binding.yaml","-r","/tmp/test.yaml"],(0,) if case=="match" else (1,))
            need(re.search(r"pass:\s*1" if case=="match" else r"fail:\s*1",log))
        rec["passed"]=True
    finally:
        data=json.dumps(rec,sort_keys=True).encode()
        seal("receipt.json",data)
        print("KY_SEALED",hashlib.sha256(data).hexdigest(),flush=True)
except Exception as e:
    print("KY_ABORT",stage,type(e).__name__,[n for f,n in __import__("traceback").walk_tb(e.__traceback__)],flush=True)
    sys.exit(3)
