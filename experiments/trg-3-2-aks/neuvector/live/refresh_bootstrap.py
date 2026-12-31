"""Short-lived init only. No user_role mutation or password rotation."""
import base64
import hmac
import json
import os
import re
import sys
import time

sys.path.insert(0,"/program")
import authorize as A

def issue(api,role,password,previous,expiry,prior_uid):
    A.need(re.fullmatch("nv32-[a-z0-9]{8}",role) and
           re.fullmatch(role+r"-bridge(?:-[a-f0-9]{8})?",previous) and
           re.fullmatch("[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",prior_uid),"identity")
    key=role+"-bridge-"+prior_uid[:8]
    A.need(key!=previous and type(expiry) is int and 0<expiry<=int(time.time())-5,"prior_key")
    # Same password derivation as the initial server-requested rotation.
    # Do not retry with another password, reset, change a role or create a user.
    seed=hmac.digest(password.encode(),("one-time-init/"+role).encode(),"sha256")
    login=api("POST","auth",dict(password=dict(username="admin",
                    password=base64.urlsafe_b64encode(seed).decode()[:26]+"-Z6a!")))
    token=(login.get("token") or {}).get("token")
    A.need(not login.get("need_to_reset_password") and isinstance(token,str) and token,"login")
    api.session=token
    own=False
    try:
        A.validate_role(api("GET","user_role/"+role),role)
        try:
            old=api("GET","api_key/"+previous)["apikey"]
        except A.Denied as exc:
            # Some controllers remove expired objects. The old Pod UID and
            # bootstrap receipt have already been checked by the coordinator.
            if str(exc)!="nv_GET_api_key_404":raise
        else:
            A.need(old["apikey_name"]==previous and old["expiration_type"]=="onehour" and
                   old["role"]=="" and old["role_domains"]=={role:[A.DOMAIN]} and
                   old["expiration_timestamp"]==expiry,"prior_role")
        A.need(int(time.time())>=expiry+5,"prior_key")
        answer=api("POST","api_key",dict(apikey=dict(apikey_name=key,
                   description="Temporary monitor and target quarantine",
                   role="",role_domains={role:[A.DOMAIN]},expiration_type="onehour")))
        own=True
        secret=answer["apikey"]["apikey_secret"]
        A.need(answer["apikey"]["apikey_name"]==key and re.fullmatch(r"[!-9;-~]{12,4096}",secret),"key")
        expires=A.validate_key(A.read_created(api,"api_key/"+key),key,role,int(time.time()))
        A.validate_role(api("GET","user_role/"+role),role)
        return key+":"+secret,expires
    except Exception:
        if own:api("DELETE","api_key/"+key)
        raise
    finally:
        api("DELETE","auth")
        api.session=None

def main():
    import cryptography
    A.need(sys.version_info[:3]==(3,12,16) and cryptography.__version__=="48.0.1","runtime")
    os.umask(0o077)
    A.need(not (A.OUT/"key").exists() and not (A.OUT/"expiry").exists(),"existing")
    value,expires=issue(A.Admin(),os.environ["NV_RUN"],A.SECRET.read_text().strip(),
                        os.environ["NV_PREV_KEY"],int(os.environ["NV_PREV_EXPIRY"]),os.environ["NV_PREV_UID"])
    with (A.OUT/"key").open("x") as f:f.write(value)
    with (A.OUT/"expiry").open("x") as f:f.write(str(expires))
    print(json.dumps(dict(stage="domain_role_verified",global_role=False,domain=A.DOMAIN,expires=expires,
                          transport="TLS",ttl_hours=1,write_checked=False,refreshed=True)))

if __name__=="__main__":
    try:main()
    except Exception as exc:
        print("REFUSED",str(exc) if isinstance(exc,A.Denied) else type(exc).__name__,file=sys.stderr)
        raise SystemExit(3)
