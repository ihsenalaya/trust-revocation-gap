"""Publish only the named, immutable bootstrap receipt. No access to CRDs or to the installer identity."""
import os,time,http.client,ssl,json,hashlib,sys
from pathlib import Path
sys.path.insert(0,"/code")
import dual
path="/api/v1/namespaces/trg-q1/configmaps/ata1-note"
sa=Path("/var/run/secrets/kubernetes.io/serviceaccount")
def get():
    conn=http.client.HTTPSConnection(os.environ["KUBERNETES_SERVICE_HOST"],int(os.environ["KUBERNETES_SERVICE_PORT_HTTPS"]),context=ssl.create_default_context(cafile=str(sa/"ca.crt")),timeout=6)
    try:
        conn.request("GET",path,headers={"Authorization":"Bearer "+(sa/"token").read_text().strip()})
        res=conn.getresponse()
        data=res.read(65537)
        if res.status!=200 or len(data)>65536:return None
        doc=json.loads(data)
        assert doc["metadata"]["name"]=="ata1-note" and doc["metadata"]["namespace"]=="trg-q1"
        return doc.get("data",{}).get("receipt")
    finally:conn.close()

def send(key,obj):
    buf=json.dumps(obj,sort_keys=True,separators=(",",":")).encode()
    dual.put("ata1/"+key+".json",buf)
def main():
    bound=time.monotonic()+300
    run={"scope":"ata1","revision":os.environ["REVISION"],"yaml_sha256":"47fe2d0ec503eaa89a057fa280cb4b7ece9ca0dad7974590baf242c65a93b0fe"}
    send("opening",run)
    while time.monotonic()<bound:
        try:raw=get()
        except (OSError,http.client.HTTPException):raw=None
        if raw:
            report=json.loads(raw)
            assert type(report.get('ok'))==bool and len(raw)<60000
            assert not any(v in raw.lower() for v in ("bearer ","access_token","private key","oidc-token","?sig="))
            send("result",dict(run,receipt=report,utc_ns=time.time_ns()))
            return
        time.sleep(2)
    send("result",dict(run,receipt={"phase":"receipt_missing","code":0,"ok":False},utc_ns=time.time_ns()))
if __name__=="__main__":main()
