"""Independent ACR readback inside an Azure job. Tokens never leave this process."""
import hashlib, http.client, json, os, re, ssl, time, urllib.parse
from pathlib import Path
import sys
sys.path.insert(0,"/opt/trg/storage")
import blob

HOST = os.environ["REGISTRY"]
if not re.fullmatch(r"[a-z0-9]{5,50}\.azurecr\.io",HOST):
    raise ValueError("registry scope")
CTX=ssl.create_default_context()
def require(value):
    if not value:
        raise ValueError("different image or invalid receipt")
def api(host,path,params=None,headers=None,cap=8<<20):
    headers=dict(headers or {})
    body=None
    if params:
        headers["Content-Type"]="application/x-www-form-urlencoded"
        body=urllib.parse.urlencode(params).encode("ascii")
    conn=http.client.HTTPSConnection(host,context=CTX,timeout=45)
    conn.request("POST" if params else "GET",path,body,headers)
    try:
        r=conn.getresponse()
        if r.status in (302,307):
            loc=urllib.parse.urlsplit(r.getheader("Location"))
            require(not params and host==HOST and loc.scheme=="https" and
                    (loc.hostname.endswith(".blob.core.windows.net") or loc.hostname.endswith(".data.azurecr.io")) and
                    loc.port in (None,443) and not loc.username and not loc.password)
            return api(loc.hostname,loc.path+"?"+loc.query,cap=cap)
        if r.status!=200:raise RuntimeError("HTTP "+str(r.status))
        data=r.read(cap+1)
        require(0<len(data)<=cap)
        return data
    finally:
        conn.close()

def account():
    c=http.client.HTTPConnection("169.254.169.254",80,timeout=10)
    q=urllib.parse.urlencode({"api-version":"2018-02-01","client_id":os.environ["AZURE_CLIENT_ID"],"resource":"https://management.azure.com/"})
    c.request("GET","/metadata/identity/oauth2/token?"+q,headers={"Metadata":"true"})
    r=c.getresponse()
    require(r.status==200)
    acc=json.loads(r.read())["access_token"]
    return json.loads(api(HOST,"/oauth2/exchange",dict(grant_type="access_token",service=HOST,access_token=acc)))["refresh_token"]

def verify(refresh,spec):
    name,tag,digest=spec
    require(re.fullmatch("trg/[a-z0-9-]+",name) and re.fullmatch("[a-z0-9-]+",tag))
    access=json.loads(api(HOST,"/oauth2/token",dict(grant_type="refresh_token",service=HOST,refresh_token=refresh,scope="repository:"+name+":pull")))["access_token"]
    headers={"Authorization":"Bearer "+access,"Accept":", ".join(("application/vnd.oci.image.index.v1+json","application/vnd.oci.image.manifest.v1+json","application/vnd.docker.distribution.manifest.list.v2+json","application/vnd.docker.distribution.manifest.v2+json"))}
    def get(path,h,size=None):
        require(re.fullmatch("sha256:[0-9a-f]{64}",h))
        data=api(HOST,"/v2/"+name+"/"+path,headers=headers,cap=256<<20)
        require("sha256:"+hashlib.sha256(data).hexdigest()==h and (size is None or size==len(data)))
        return data
    m=json.loads(get("manifests/"+tag,digest))
    require(m["schemaVersion"]==2)
    manifest=digest
    if "manifests" in m:
        [platform]=[e for e in m["manifests"] if e["platform"]["os"]=="linux" and e["platform"]["architecture"]=="amd64"]
        manifest=platform["digest"]
        m=json.loads(get("manifests/"+manifest,manifest,platform["size"]))
    cfg=m["config"]
    c=json.loads(get("blobs/"+cfg["digest"],cfg["digest"],cfg["size"]))
    require(c["os"]=="linux" and c["architecture"]=="amd64" and m["layers"])
    for layer in m["layers"]:
        get("blobs/"+layer["digest"],layer["digest"],layer["size"])
    if name in {"trg/bg-gate","trg/bg-control"}:
        require(c["config"].get("Entrypoint")==["/trg-bg"])
        require(c["config"].get("User")=="10001:10001")
        require(c["config"].get("Labels",{}).get("org.opencontainers.image.title")==name.replace("trg/","trg-"))
        require((c["config"].get("Cmd") or [])==(["gate"] if name=="trg/bg-gate" else []))
    return dict(command=c["config"].get("Cmd"),user=c["config"].get("User"),repository=name,tag=tag,root=digest,manifest=manifest,config=cfg["digest"],
                layers=[x["digest"] for x in m["layers"]],entry=c["config"].get("Entrypoint"),platform="linux/amd64",
                runtime="NOT_RUN",cosign="NOT_RUN")
def main():
    report={"scope":"ACR_readback_only","images":[]}
    run=os.environ["RUN"]
    dest="checks/"+run+"/oci.json"
    try:
        refresh=account()
        for spec in json.loads(os.environ["EXPECTED"]):
            result=verify(refresh,spec)
            print("OCI_IMAGE",json.dumps(result,sort_keys=True),flush=True)
            report["images"].append(result)
        report["passed"]=True
    except Exception as e:
        print("OCI_ERROR",type(e).__name__,str(e) if type(e)==RuntimeError and re.fullmatch("HTTP [0-9]+",str(e)) else "unverified",[n for f,n in __import__("traceback").walk_tb(e.__traceback__)])
        report["passed"]=False
    data=json.dumps(report,sort_keys=True).encode()
    for c in blob.stores("aci")[:2]:
        c.put(dest,data)
        require(c.get(dest)==data)
    print("OCI_SEALED",hashlib.sha256(data).hexdigest())
    return 0 if report["passed"] else 3
if __name__=="__main__":
    sys.exit(main())
