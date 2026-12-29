#!/usr/bin/env python3
"""Azure only, source import by hash from private GPv2. No SCM, no user profile."""
import datetime,email.utils,hashlib,http.client,json,os,pathlib,re,ssl,subprocess,sys,time,urllib.parse,zipfile,io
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
    b=r.read(250000000)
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
    stage="terraform"
    tf=pathlib.Path("/tmp/terraform")
    with zipfile.ZipFile(io.BytesIO(read("364c6ee08b0cb8fcbb28a115aacb2aa48e88abc56c149170bd65c2f75d98ea8d"))) as z:
        tf.write_bytes(z.read("terraform"))
    tf.chmod(0o700)
    for vendor,provider,version,h in [
        ("hashicorp","azurerm","4.70.0","674e9289684754583b3b80c9cb65d054bd5f4556475ac50ffb7d7e3626f48f2f"),
        ("azure","azapi","2.5.0","9bbddd9312a8e0819c2262d640a6852be64414347f068ffe4513c09b36b7cfe7")]:
        stage=provider
        directory=pathlib.Path("/tmp/mirror/registry.terraform.io")/vendor/provider
        directory.mkdir(parents=True)
        (directory/f"terraform-provider-{provider}_{version}_linux_amd64.zip").write_bytes(read(h))
    config=pathlib.Path("/tmp/terraform.rc")
    config.write_text('disable_checkpoint=true\nprovider_installation {\nfilesystem_mirror {\npath="/tmp/mirror"\n}\n}\n')
    os.environ.update(TF_CLI_CONFIG_FILE=str(config),TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1",
        TF_INPUT="0",ARM_USE_MSI="true",ARM_USE_CLI="false",ARM_CLIENT_ID=os.environ["AZURE_CLIENT_ID"])
    def safe(msg):
        msg=re.sub(r'(?:[a-fA-F0-9]{8}-[a-fA-F0-9-]{27,}|https?://\S+|/subscriptions/\S+)','[id]',msg)
        return ' '.join(x[:200] for x in msg.splitlines() if x.strip() and not re.search(r'(?i)secret|token|key=|authorization|signature|sas',x))[:660]
    def invoke(*args):
        return subprocess.run([str(tf),*args],capture_output=True,timeout=100)
    results={}
    for m in ['cluster','foundation','safety']:
        stage=m
        os.chdir(root/"terraform"/m)
        init=invoke("init","-backend=false","-no-color")
        if init.returncode:
            print("TF_INIT",m,safe(init.stderr.decode()))
            results[m]=False
            continue
        validation=invoke("validate","-json")
        v=json.loads(validation.stdout)
        results[m]=v["valid"]
        print("TF_VALIDATE",m,v["valid"],v["error_count"],v["warning_count"],flush=True)
        for t in v["diagnostics"][:6]:
            print("TF_INFO",m,t.get("range",{}).get("start",{}).get("line"),safe(t["summary"]+" "+t["detail"])[:300])
    if results["foundation"]:
        stage="import"
        os.chdir(root/"terraform"/"foundation")
        init=invoke("init","-reconfigure","-no-color")
        results["state"]=not init.returncode
        print("TF_STATE",init.returncode,safe(init.stderr.decode()))
        if not init.returncode:
            p=invoke("plan","-no-color","-lock-timeout=20s","-out=/dev/shm/tfplan")
            print("TF_PLAN",p.returncode,safe(p.stderr.decode()))
            results["plan"]=False
            if not p.returncode:
                obj=json.loads(invoke("show","-json","/dev/shm/tfplan").stdout)
                imports=[i for i in obj["resource_changes"] if i["change"].get("importing")]
                actions=[i["address"] for i in obj["resource_changes"] if i["change"]["actions"] not in (["no-op"],["read"])]
                results["plan"]=not actions and len(imports)==19
                print("TF_IMPORT",len(imports),len(actions),[x.split("[")[0] for x in actions][:10])
                stage="no_change_guard"
                q=subprocess.run([sys.executable,"-I","-B","-S","test_guard.py"],capture_output=True,timeout=20)
                print("TF_REGRESSIONS",q.returncode,flush=True)
                need(q.returncode==0 and all(results[x] for x in ("foundation","cluster","safety","state")) and not actions)
                import runpy
                guard=runpy.run_path("guard.py")["check"]
                try:
                    print("TF_GUARD",guard(obj,"new" if imports else "repeat"),flush=True)
                except Exception as e:
                    print("TF_REASON",[n for f,n in __import__("traceback").walk_tb(e.__traceback__)],flush=True)
                    raise
                if imports:
                    stage="import_only"
                    v=invoke("apply","-no-color","-auto-approve","/dev/shm/tfplan")
                    print("TF_APPLY",v.returncode,safe(v.stderr.decode()))
                    need(v.returncode==0)
                stage="replay"
                p=invoke("plan","-detailed-exitcode","-no-color","-out=/dev/shm/again")
                need(p.returncode==0)
                print("TF_REPEAT",guard(json.loads(invoke("show","-json","/dev/shm/again").stdout),"repeat"),flush=True)
                results["plan"]=True
    if all(results.values()):
        stage="safety"
        os.chdir(root/"terraform"/"safety")
        init=invoke("init","-reconfigure","-no-color")
        need(init.returncode==0)
        p=invoke("plan","-no-color","-lock-timeout=20s","-out=/dev/shm/tfsafety")
        print("TF_SAFETY",p.returncode,safe(p.stderr.decode()),flush=True)
        need(p.returncode==0)
        obj=json.loads(invoke("show","-json","/dev/shm/tfsafety").stdout)
        changes=[r for r in obj["resource_changes"] if r["mode"]=="managed"]
        need(len(changes)==1 and changes[0]["address"]=="azapi_resource.guard")
        item=changes[0]["change"]
        print("TF_GUARD_ACTIONS",item["actions"],flush=True)
        if item["actions"]!=["no-op"]:
            def compare(old,new,k=""):
                if isinstance(old,dict) and isinstance(new,dict):
                    for key in old.keys()|new.keys():compare(old.get(key),new.get(key),k+"/"+key)
                elif isinstance(old,list) and isinstance(new,list) and len(old)==len(new):
                    for i,(l,r) in enumerate(zip(old,new)):compare(l,r,k+"/seq")
                elif old!=new:
                    print("TF_DRIFT",safe(k),type(old).__name__,type(new).__name__)
            compare(item["before"],item["after"])
        expected="/subscriptions/"+os.environ["ARM_SUBSCRIPTION_ID"]+"/resourceGroups/rg-trg31aks-19d3b7b-261229/providers/Microsoft.Logic/workflows/trg31-safe-stop"
        need(item["actions"]==["no-op"] and item["after"]["id"].lower()==expected.lower())
        need(item["after"]["body"]["properties"]["state"]=="Disabled")
        if item.get("importing"):
            need(item["importing"]["id"]==expected+"?api-version=2019-05-01")
            need(invoke("apply","-no-color","-auto-approve","/dev/shm/tfsafety").returncode==0)
        need(invoke("plan","-no-color","-detailed-exitcode").returncode==0)
        results["safety-replay"]=True
    print("TF_COMPLETE",results,flush=True)
    sys.exit(0 if all(results.values()) else 4)
except Exception as e:
    print("TF_ABORT",stage,type(e).__name__,[n for f,n in __import__("traceback").walk_tb(e.__traceback__)],flush=True)
    sys.exit(3)
