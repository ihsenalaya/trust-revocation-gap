"""Azure Automation. Only reads the pinned ACI targets and seals two private copies."""
import datetime, email.utils, hashlib, json, os, re, time, urllib.error, urllib.parse, urllib.request
CAMPAIGN = "trg31aks-19d3b7b-261229"
SUB = "__SCOPE_FROM_FHIR__"
TARGETS = __TARGETS__
STORES = ("trg31apr19d3b7b261229","trg31bpr19d3b7b261229")
VERSION = "aci-archive-v1"
START=time.monotonic()
STAGE="entry"
def need(ok):
    if not ok: raise ValueError(STAGE)
def pack(x):
    return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()
def sha(b):
    return hashlib.sha256(b).hexdigest()
class LocalOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):
        raise ValueError("redirect")
opener=urllib.request.build_opener(LocalOnly)
def ask(url,h=None,data=None,method="GET",codes=(200,)):
    need(time.monotonic()-START<480)
    try:
        req=urllib.request.Request(url,method=method,data=data,headers=h or {})
        with opener.open(req,timeout=22) as r:
            raw=r.read(8*1024*1024+1)
            need(r.status in codes and len(raw)<=8*1024*1024)
            return r.status,r.headers,raw
    except urllib.error.HTTPError as ex:
        if ex.code not in codes: raise
        return ex.code,ex.headers,b""
def msi(resource):
    url=os.getenv("IDENTITY_ENDPOINT")+"?resource="+resource
    h={"X-IDENTITY-HEADER":os.environ["IDENTITY_HEADER"],"Metadata":"True"}
    return "Bearer "+json.loads(ask(url,h)[2])["access_token"]
def remote(account,path,content):
    global STAGE
    url="https://"+account+".blob.core.windows.net/evidence/"+VERSION+"/"+path
    h={"Authorization":BLOB,"x-ms-version":"2023-11-03","x-ms-date":email.utils.formatdate(usegmt=True)}
    STAGE="conditional-write"
    status,headers,_=ask(url,{**h,"x-ms-blob-type":"BlockBlob","Content-Type":"application/octet-stream",
                "x-ms-meta-sha256":sha(content),"If-None-Match":"*"},content,"PUT",(201,409,412))
    STAGE="read-after-write"
    _,headers,raw=ask(url,h)
    need(headers.get("x-ms-server-encrypted")=="true" and headers.get("x-ms-meta-sha256")==sha(content))
    need(raw==content and sha(raw)==sha(content))
    return sha(raw)
def both(key,b):
    pins=[remote(s,key,b) for s in STORES]
    need(pins==[sha(b),sha(b)])
def one(t):
    global STAGE
    name=t["name"]
    STAGE="arm-group"
    path="/subscriptions/"+SUB+"/resourceGroups/rg-"+CAMPAIGN+"/providers/Microsoft.ContainerInstance/containerGroups/"+name
    uri="https://management.azure.com"+path
    version="?api-version=2023-05-01"
    need(re.fullmatch("aci-trg31-[a-z0-9-]+",name))
    def read_group():
        j=json.loads(ask(uri+version,{"Authorization":ARM})[2])
        need(j["id"].lower()==path.lower() and j["location"]=="francecentral")
        tags=j["tags"]
        need(tags["campaign"]==CAMPAIGN and tags["owner"]=="trg31-research" and tags.get("source")==t["source"])
        p=j["properties"]
        need(not p.get("volumes") and not p.get("initContainers") and not p.get("ipAddress"))
        need(p["restartPolicy"]=="Never" and not p.get("imageRegistryCredentials"))
        state=p["instanceView"]["state"]
        need(state==t["state"] and state in ("Succeeded","Failed","Stopped"))
        [c]=p["containers"]
        need(c["name"]=="runner" and not c["properties"].get("volumeMounts"))
        cp=c["properties"]
        cur=cp["instanceView"]["currentState"]
        need(cur["state"]=="Terminated" and cur.get("exitCode")==t["exit"])
        need(cp["image"].endswith("@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"))
        for k,r in (("startTime","start"),("finishTime","end")):
            need((not t[r] and not cur.get(k)) or (t[r] and cur.get(k,"")[:19]==t[r][:19]))
        need(all(not v.get("secureValue") for v in cp.get("environmentVariables",[])))
        return pack(dict(scope=name,resource_sha256=sha(path.lower().encode()),region=j["location"],tags=tags,
            state=state,group=p["instanceView"],container=cp["instanceView"],identity_type=j.get("identity",{}).get("type"),
            image=cp["image"],resources=cp["resources"],restart=p["restartPolicy"],provisioning=p["provisioningState"],
            command_sha256=sha(pack(cp["command"])),variables_sha256=sha(pack(cp.get("environmentVariables",[])))))
    data=read_group()
    STAGE="logs"
    loguri=uri+"/containers/runner/logs"+version
    raw=json.loads(ask(loguri,{"Authorization":ARM})[2])["content"].encode("utf-8")
    need(0<len(raw)<16384 and len(raw.splitlines())<1000)
    need(not re.search(rb"(?i)(bearer [a-z0-9._-]{16,}|accountkey=|[?&]sig=|-----BEGIN .*PRIVATE KEY)",raw))
    STAGE="stable"
    need(read_group()==data and json.loads(ask(loguri,{"Authorization":ARM})[2])["content"].encode("utf-8")==raw)
    index=dict(schema="trg.aci.archive/1",name=name,state=t["state"],log_bytes=len(raw),log_sha256=sha(raw),
               state_bytes=len(data),state_sha256=sha(data),source=t["source"],exit=t["exit"])
    manifest=pack(index)
    base=name+"/"+sha(manifest)+"/"
    for filename,b in (("state.json",data),("runner.log",raw),("manifest.json",manifest)):
        both(base+filename,b)
    STAGE="final"
    need(read_group()==data)
    print("TRG_RECEIPT "+pack(dict(index,archive_sha256=sha(manifest),copies_verified=2)).decode(),flush=True)
def fail(name,e):
    print("TRG_REFUSE",name,STAGE,type(e).__name__,getattr(e,"code",0),flush=True)
try:
    STAGE="identity"
    ARM=msi("https://management.azure.com/")
    BLOB=msi("https://storage.azure.com/")
except Exception as e:
    fail("all",e)
    raise RuntimeError(STAGE) from None
failed=0
for t in TARGETS:
    try:
        one(t)
    except Exception as e:
        fail(t["name"],e)
        failed+=1
print("TRG_COPIES",len(TARGETS)-failed,len(TARGETS),flush=True)
if failed: raise RuntimeError("archive incomplete")
