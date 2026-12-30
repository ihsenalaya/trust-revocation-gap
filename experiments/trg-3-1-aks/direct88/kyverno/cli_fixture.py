"""CLI-only Kyverno checks with a synthetic loopback OCI fixture. Never an AKS result."""
import base64
import copy
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import threading
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
import yaml

BASE=Path(__file__).resolve().parent
SCRATCH=BASE/'.scratch'
MEDIA='application/vnd.oci.image.manifest.v1+json'
REPO='trg/fixture'
DATA={}


def need(v,why):
    if not v:raise ValueError(why)


def sha(v):return 'sha256:'+hashlib.sha256(v).hexdigest()


def pack(o):return json.dumps(o,sort_keys=True,separators=(',',':')).encode()


class Listener(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def answer(self,body):
        if self.path=='/v2/':
            media,raw='application/json',b'{}'
        elif self.path in DATA:
            media,raw=DATA[self.path]
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Docker-Distribution-Api-Version','registry/2.0')
        self.send_header('Docker-Content-Digest',sha(raw))
        self.send_header('Content-Type',media)
        self.send_header('Content-Length',str(len(raw)))
        self.end_headers()
        if body:self.wfile.write(raw)
    def do_GET(self):self.answer(True)
    def do_HEAD(self):self.answer(False)


def blob(raw,media):
    DATA['/v2/'+REPO+'/blobs/'+sha(raw)]=(media,raw)
    return dict(mediaType=media,digest=sha(raw),size=len(raw))


def manifest(label,layers,tag=None):
    cfg=pack(dict(os='linux',architecture='amd64',config=dict(Labels={'role':label}),
                  rootfs=dict(type='layers',diff_ids=[])))
    m=pack(dict(schemaVersion=2,mediaType=MEDIA,config=blob(cfg,'application/vnd.oci.image.config.v1+json'),
                layers=layers))
    DATA['/v2/'+REPO+'/manifests/'+(tag or sha(m))]=(MEDIA,m)
    return sha(m)


def fixture(host,label,key=None):
    h=manifest(label,[])
    if key is not None:
        payload=pack(dict(critical=dict(identity={'docker-reference':host+'/'+REPO},
            image={'docker-manifest-digest':h},type='cosign container image signature'),optional=None))
        signature=key.sign(payload,ec.ECDSA(hashes.SHA256()))
        layer=blob(payload,'application/vnd.dev.cosign.simplesigning.v1+json')
        layer['annotations']={'dev.cosignproject.cosign/signature':base64.b64encode(signature).decode()}
        manifest(label+'-signature',[layer],h.replace(':','-')+'.sig')
    return host+'/'+REPO+'@'+h


def main():
    key=ec.generate_private_key(ec.SECP256R1())
    pub=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    c=dict(registry='trg31test.azurecr.io',run='scope-test',generation=1,publicKey=pub)
    def command(action,**kw):
        return json.loads(sp.check_output(['node',str(BASE/'policy.cjs'),action],input=pack(dict(c,**kw))))
    p=command('initial')
    images=command('images')
    uid='11111111-2222-4333-a444-555555555555'
    live=copy.deepcopy(p)
    live['metadata'].update(uid=uid,resourceVersion='opaque.1')
    patch=command('revoke',uid=uid,revoke=images['blue'],live=live,nextGeneration=2)
    with ThreadingHTTPServer(('127.0.0.1',0),Listener) as r,tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
        host='127.0.0.1:'+str(r.server_port)
        th=threading.Thread(target=r.serve_forever,daemon=True)
        th.start()
        fixtures={k:fixture(host,k,key) for k in ('blue','green','gate','proxy')}
        fixtures['backend']=fixtures['proxy']
        refs={k:images[k] for k in fixtures}
        cli=SCRATCH/'kyverno'
        env=dict(HOME=tmp,KUBECONFIG='/dev/null',TMPDIR=tmp,PATH='/usr/bin:/bin',GOMAXPROCS='2',
                 HTTPS_PROXY='http://127.0.0.1:1',HTTP_PROXY='http://127.0.0.1:1',NO_PROXY='127.0.0.1')
        version=sp.check_output([str(cli),'version'],env=env,cwd=tmp)
        need(b'1.20.0' in version,'CLI version')
        cases=[('blue','approved',False),('green','approved',False),('blue','revoked',True),
               ('green','approved',True),('green','unsigned',False),('green','untrusted',False)]
        try:
            for role,result,revoked in cases:
                policy=copy.deepcopy(p)
                if revoked:policy['spec']=copy.deepcopy(patch[-1]['value'])
                # CLI has neither an API namespace lister nor the lab's ACR credential.
                del policy['spec']['matchConstraints']['namespaceSelector'],policy['spec']['credentials']['secrets']
                f=fixtures.copy()
                if result=='unsigned':f[role]=fixture(host,'unsigned')
                elif result=='untrusted':f[role]=fixture(host,'untrusted',ec.generate_private_key(ec.SECP256R1()))
                pod=command('dry',role=role)
                for obj,name in [(policy,'policy'),(pod,'resource')]:
                    text=pack(obj).decode()
                    for k,orig in refs.items():text=text.replace(orig,f[k])
                    need('azurecr.io' not in text,'external reference')
                    (Path(tmp)/(name+'.yaml')).write_text(text)
                ret=sp.run([str(cli),'apply','policy.yaml','-r','resource.yaml','--registry','--policy-report'],
                           cwd=tmp,env=env,stdout=sp.PIPE,stderr=sp.PIPE,timeout=18)
                report=yaml.safe_load(ret.stdout)
                if not report:raise ValueError('CLI did not return a report')
                findings=report.get('results',[])
                values=[i['result'] for i in findings]
                messages=' '.join(i.get('message','') for i in findings)
                print('FIXTURE',role,result,revoked,ret.returncode,values,flush=True)
                if result=='approved':ok=ret.returncode==0 and values==['pass']
                elif result=='revoked':ok=ret.returncode!=0 and 'fail' in values and 'TRG-K-REVOKED-BLUE' in messages
                else:ok=ret.returncode!=0 and any(x in messages.lower() for x in
                    ('no matching signatures','no signatures','no valid signatures','signature not found'))
                if not ok:
                    print('Unexpected CLI finding',messages[:260],file=sys.stderr)
                    raise ValueError('verdict')
        finally:
            r.shutdown()
            th.join(3)


if __name__=='__main__':main()
