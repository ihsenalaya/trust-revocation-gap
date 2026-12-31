"""Software checks of the exact verifier compiled for the client. Linux only."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def check(binary):
    def b(x):
        return base64.b64encode(x).decode()
    key=Ed25519PrivateKey.generate()
    pub=b(key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))
    def post(msg, expected, tamper=False):
        data=json.dumps(msg,separators=(',',':')).encode()
        sig=key.sign(b'TRG32/route39/v1|'+data)
        packet=json.dumps(dict(data=b(data),signature=b(sig[::-1] if tamper else sig))).encode()
        result=subprocess.run([binary,'check39',pub],input=packet,env=dict(os.environ,RUN='run',POD='peer'),
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3)
        if (result.returncode==0)!=expected or (expected and json.loads(result.stdout)!=msg):
            raise ValueError('unexpected verifier outcome')
    now=time.monotonic_ns()
    body=dict(run='run',client=hashlib.sha256(b'peer').hexdigest(),target='t',at=now-20,
              prev=3,denied=4,generation=5,active=now-3,sent=now,
              until=time.clock_gettime_ns(time.CLOCK_BOOTTIME)+5_000_000_000,record='d')
    post(body,True)
    post(body,False,True)
    for k,v in [('run','other'),('client','other'),('generation',3),('denied',5),('until',1),
                ('sent',now+10**10),('active',now-25)]:
        post(dict(body,**{k:v}),False)
    print('one signed message accepted and eight invalid messages rejected')


if __name__=='__main__':
    check(str(Path(sys.argv[1]).resolve()))
