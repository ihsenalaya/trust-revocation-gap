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
    stages=[("qualifier","qualification/test_run.py"),("oci","infra/oci.py"),("clock","control/clock.py")]
    record={"source":src,"task":run,"stages":{}}
    rc=0
    for stage,file in stages:
        argv=["python3","-I","-B","-S",str(root/file)]
        if stage=="clock":
            argv += [run,str(root/"clock.json")]
        q=subprocess.run(argv,cwd=root,capture_output=True,timeout=260,env={**os.environ,"TRG_ADMIT_IN_AZURE":"1"})
        if stage=="clock" and (root/"clock.json").is_file():
            record["clock_sha256"]=seal("clock.json",(root/"clock.json").read_bytes())
        raw=q.stdout+q.stderr
        print("OCI_TEST",stage,q.returncode,flush=True)
        for line in raw.decode(errors="replace").splitlines():
            if line.startswith(("CLOCK_","Ran ","OCI_","FAIL:","ERROR:","ModuleNotFoundError:","ValueError:","KeyError:","AssertionError:")):
                print("OCI_TRACE",line[:1450],flush=True)
        record["stages"][stage]=dict(exit=q.returncode,sha256=hashlib.sha256(raw).hexdigest())
        k="checks/"+run+"/"+stage+".txt"
        for copy in (a,b):
            copy.put(k,raw)
            need(copy.get(k)==raw)
        rc=max(rc,abs(q.returncode))
    data=json.dumps(record,sort_keys=True).encode()
    for copy in (a,b):
        k="checks/"+run+"/report.json"
        copy.put(k,data)
        need(copy.get(k)==data)
    print("OCI_REPORT",hashlib.sha256(data).hexdigest(),flush=True)
    sys.exit(rc)
except Exception as e:
    print("OCI_ABORT",stage,type(e).__name__,[n for f,n in __import__("traceback").walk_tb(e.__traceback__)],flush=True)
    sys.exit(3)
