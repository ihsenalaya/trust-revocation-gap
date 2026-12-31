"""Init container only. Enrol one one-hour, domain-only key via verified private TLS."""
from pathlib import Path
import http.client
import json
import os
import re
import ssl
import sys
import time

sys.path.insert(0,"/p5")
SERVICE="neuvector-svc-controller-api.trg32-nv.svc"
DOMAIN="trg31-hc-a"
CA="/ca/ca.crt"
SECRET=Path("/bootstrap/bootstrapPassword")
OUT=Path("/private")
class Denied(Exception):
    pass

def need(v,code):
    if not v:raise Denied(code)

class Admin:
    def __init__(self):
        self.ctx=ssl.create_default_context(cafile=CA)
        self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.session=None
    def __call__(self,op,path,body=None):
        c=http.client.HTTPSConnection(SERVICE,10443,timeout=4,context=self.ctx)
        try:
            headers={"Accept":"application/json","Content-Type":"application/json","Connection":"close"}
            if self.session:headers["X-Auth-Token"]=self.session
            raw=None if body is None else json.dumps(body,separators=(",",":")).encode()
            c.request(op,"/v1/"+path,raw,headers)
            res=c.getresponse()
            text=res.read(1024**2+1)
            need(res.status==200,"nv_"+op+"_"+path.split("/")[0]+"_"+str(res.status))
            need(len(text)<=1024**2,"size")
            doc=json.loads(text) if text else {}
            # Never log values or user-defined field names.
            if path=="auth" and op=="POST":
                need(isinstance(doc,dict) and (isinstance(doc.get("token"),dict) or
                     (doc.get("token") is None and doc.get("need_to_reset_password") is True)),"login_no_token")
            return doc
        finally:c.close()

def validate_role(obj,name):
    role=obj["role"]
    need(role["name"]==name and role.get("reserved") is False,"wrong_role")
    active=[p for p in role["permissions"] if p["write"] or p["read"]]
    need(len(active)==1 and active[0]["id"]=="rt_policy" and active[0]["read"] is True and active[0]["write"] is True,"rights")

def validate_key(obj,name,role,now):
    key=obj["apikey"]
    expiry=key["expiration_timestamp"]
    need(key["apikey_name"]==name and key["role"]=="" and key["role_domains"]=={role:[DOMAIN]}
        and key["expiration_type"]=="onehour" and now+3400<=expiry<=now+3605,"key_scope")
    return expiry

def read_created(api,path):
    for delay in (0,.1,.25,.5,1,2):
        time.sleep(delay)
        try:
            return api("GET",path)
        except Denied as exc:
            if str(exc)!="nv_GET_"+path.split("/")[0]+"_404":
                raise
    raise Denied("unconfirmed_create")

def create(api,role,password):
    need(re.fullmatch("nv32-[a-z0-9]{8}",role),"name")
    args=dict(username="admin",password=password)
    if os.getenv("NV_BOOTSTRAP_ROTATED")=="yes":
        import hmac,base64
        seed=hmac.digest(password.encode(),("one-time-init/"+role).encode(),"sha256")
        args["password"]=base64.urlsafe_b64encode(seed).decode()[:26]+"-Z6a!"
    login=api("POST","auth",dict(password=args))
    if login.get("need_to_reset_password") is True:
        # Only the disposable lab tenant. No static replacement credential in the image.
        import hmac,base64
        seed=hmac.digest(password.encode(),("one-time-init/"+role).encode(),"sha256")
        args["new_password"]=base64.urlsafe_b64encode(seed).decode()[:26]+"-Z6a!"
        login=api("POST","auth",dict(password=args))
        need(login.get("need_to_reset_password") is not True,"password_reset_pending")
        print("bootstrap_rotated",file=sys.stderr)
    token=login["token"]["token"]
    need(isinstance(token,str) and token,"login")
    api.session=token
    key=role+"-bridge"
    role_made=key_made=False
    try:
        # Never adopt or replace an existing role or key.
        api("POST","user_role",dict(config=dict(name=role,comment="TRG32 temporary runtime-only bridge",
            permissions=[dict(id="rt_policy",read=True,write=True)])))
        role_made=True
        validate_role(read_created(api,"user_role/"+role),role)
        response=api("POST","api_key",dict(apikey=dict(apikey_name=key,description="Temporary monitor and target quarantine",
                              role="",role_domains={role:[DOMAIN]},expiration_type="onehour")))
        key_made=True
        secret=response["apikey"]["apikey_secret"]
        need(response["apikey"]["apikey_name"]==key and re.fullmatch(r"[!-9;-~]{12,4096}",secret),"key")
        expiry=validate_key(read_created(api,"api_key/"+key),key,role,int(time.time()))
        return key+":"+secret,expiry
    except Exception:
        if key_made:api("DELETE","api_key/"+key)
        if role_made:api("DELETE","user_role/"+role)
        raise
    finally:
        api("DELETE","auth")
        api.session=None

def main():
    import cryptography
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    need(sys.version_info[:3]==(3,12,16) and cryptography.__version__=="48.0.1","runtime")
    os.umask(0o077)
    need(not (OUT/"key").exists(),"existing")
    value,expires=create(Admin(),os.environ["NV_RUN"],SECRET.read_text().strip())
    with (OUT/"key").open("x") as f:f.write(value)
    with (OUT/"expiry").open("x") as f:f.write(str(expires))
    print(json.dumps(dict(stage="domain_role_verified",global_role=False,domain=DOMAIN,expires=expires,
                          transport="TLS",ttl_hours=1,write_checked=False)))
if __name__=="__main__":
    try:main()
    except Exception as e:
        import traceback
        lines=[str(f.lineno) for f in traceback.extract_tb(e.__traceback__) if f.filename==__file__]
        print("REFUSED",str(e) if isinstance(e,Denied) else type(e).__name__,",".join(lines),file=sys.stderr)
        raise SystemExit(3)
