"""Independent observation of the signed source: no client-side bearer or private key."""
from pathlib import Path
import ipaddress,os,base64,json,time,hashlib,http.client
import sys
sys.path.insert(0,"/p5")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def check(ok):
    if not ok: raise ValueError("unexpected signed source")

ip=os.environ["SOURCE_IP"]
image=os.environ["IMAGE"]
check(ipaddress.ip_address(ip).is_private and image.count("@sha256:")==1)
end=int(os.environ["START_UTC_NS"])+91*10**9
key=os.environ["SOURCE_KEY"]
pub=Ed25519PublicKey.from_public_bytes(base64.b64decode(key,validate=True))
seen=None
last=0
while time.time_ns()<end:
    conn=http.client.HTTPConnection(ip,8080,timeout=.6)
    try:
        begin=time.time_ns()
        conn.request("GET","/evidence/"+image,headers={"Connection":"close"})
        response=conn.getresponse()
        raw=response.read(32769)
        if response.status!=200:
            check(not seen)
        else:
            check(len(raw)<32769)
            msg=json.loads(raw)
            check(msg["signing_key_b64"]==key)
            blob=base64.b64decode(msg["payload_b64"],validate=True)
            pub.verify(base64.b64decode(msg["signature_b64"],validate=True),blob)
            digest=hashlib.sha256(blob).hexdigest()
            data=json.loads(blob)
            check(digest==msg["payload_sha256"] and data==msg["statement"] and data["subject"]==image)
            if digest!=seen:
                check(data["version"]>last)
                print(json.dumps(dict(pre=begin,post=time.time_ns(),payload_b64=msg["payload_b64"],
                     source_signature=msg["signature_b64"],digest=digest),separators=(",",":")),flush=True)
                seen=digest
                last=data["version"]
    finally:
        conn.close()
    time.sleep(.25)
