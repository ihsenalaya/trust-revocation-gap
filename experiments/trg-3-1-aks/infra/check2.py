#!/usr/bin/env python3
"""Azure only, source import by hash from private GPv2. No SCM, no user profile."""
import datetime,email.utils,hashlib,http.client,json,os,pathlib,re,ssl,subprocess,sys,time,urllib.parse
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
    b=r.read(8000000)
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
    rc=0
    record={"source":src,"job":run,"kernel":os.uname().release,"python":sys.version.split()[0],"checks":{}}
    def call(name,args,timeout):
        global stage,rc
        stage=name
        try:
            q=subprocess.run(args,input=b"",stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
            output=q.stdout
            code=q.returncode
        except subprocess.TimeoutExpired as e:
            output=(e.stdout or b"")+b"\nTIMEOUT"
            code=124
        # Raw diagnostic logs stay in two private stores.
        print("PLAN_RC",name,code,flush=True)
        if code:
            for err in output.decode(errors="replace").splitlines():
                if err.startswith(("FAIL:","ERROR:","ValueError:","AssertionError:","ModuleNotFoundError:","KeyError:","TypeError:")):
                    print("PLAN_ERROR",err[:145],flush=True)
        rc=max(rc,abs(code))
        record["checks"][name]={"exit":code,"sha256":hashlib.sha256(output).hexdigest()}
        try:seal(name+".txt",output or b"\n")
        except Exception as e:
            print("receipt_error",name,type(e).__name__,getattr(e,"code","error"),flush=True)
            rc=max(4,rc)
        return code
    stage="import"
    sys.path.insert(0,str(root/"plans"))
    import import_sources
    dest=pathlib.Path("/tmp/checked-imports")
    for key,(commit,name,oid,digest) in import_sources.source_list().items():
        body=read(digest)
        import_sources.verify(body,oid,digest)
        target=dest/commit/name
        need(target.resolve().is_relative_to(dest) and not target.exists())
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(body)
    print("PLAN_SOURCES 26",flush=True)
    python=["python3","-I","-B","-S"]
    for script in ("plans/test_seal.py","storage/test_live.py"):
        call(pathlib.Path(script).stem,python+[str(root/script)],35)
    if call("plan_tests",python+[str(root/"plans/test_plan.py"),str(dest)],50)==0 and call("plan_render",python+[str(root/"plans/build.py"),str(dest),"/tmp/checked-plan"],50)==0:
        stage="archive"
        directory=pathlib.Path("/tmp/checked-plan")
        checks=(directory/"SHA256SUMS").read_text().splitlines()
        need(len(checks)==7)
        for row in checks:
            h,p=row.split("  ")
            need(hashlib.sha256((directory/p).read_bytes()).hexdigest()==h)
        print("PLAN_VALID",len((directory/"plan.jsonl").read_text().splitlines()),flush=True)
        record["artifacts"]={p.name:seal("plan/"+p.name,p.read_bytes()) for p in sorted(directory.iterdir()) if p.is_file()}
    stage="finish"
    print("sealed",seal("receipt.json",json.dumps(record,sort_keys=True).encode()),"rc",rc,flush=True)
    sys.exit(rc)
except Exception as e:
    print("abort",stage,type(e).__name__,getattr(e,"code","error"),[n for f,n in __import__("traceback").walk_tb(e.__traceback__)],flush=True)
    sys.exit(3)
