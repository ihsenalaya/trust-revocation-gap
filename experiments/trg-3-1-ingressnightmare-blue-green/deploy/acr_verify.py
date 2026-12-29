"""Read-only verification for an existing authorized build in a private ACR.
Usage under Linux with an authenticated Azure CLI: python3 -I -B deploy/acr_verify.py NAME RESULTS_NEW
No creation, upload, secrets on disk or logging of authentication data.
"""
import os,json,urllib.request as req,urllib.parse as parse,sys,subprocess,hashlib,tarfile,io,datetime,base64,gzip
from pathlib import Path
import re
name=sys.argv[1]
if not re.fullmatch('trg31bg[a-z0-9]{5,16}',name)or not __debug__:raise SystemExit(64)
server=name+'.azurecr.io'
p=Path(sys.argv[2])
p.mkdir(mode=0o700)
c=json.loads((Path(__file__).resolve().parents[1]/'checks/build-inputs.json').read_bytes())
root='https://'+server
class Safe(req.HTTPRedirectHandler):
 def redirect_request(self,r,*a):
  z=super().redirect_request(r,*a)
  if z:
   assert z.full_url.startswith('https://')
   z.remove_header('Authorization')
  return z
op=req.build_opener(Safe())
def cli(*args):
 return json.loads(subprocess.check_output(['az','acr',*args,'--only-show-errors','-o','json'],stdin=subprocess.DEVNULL))
token=cli('login','-n',name,'--expose-token')['accessToken']
def sha(b):return hashlib.sha256(b).hexdigest()
for s in ('agent','control','bench'):
 assert s in c
 repo='trg31/'+s
 run=next(k for k in cli('task','list-runs','-r',name) if k['status']=='Succeeded' and any(x['repository']==repo for x in k['outputImages']))
 meta=cli('repository','show','-n',name,'--image',repo+':bg1')
 assert run['outputImages'][0]['digest']==meta['digest']
 tok=json.load(op.open(root+'/oauth2/token',parse.urlencode({'grant_type':'refresh_token','service':server,'scope':'repository:'+repo+':pull','refresh_token':token}).encode(),timeout=20))['access_token']
 def pull(typ,digest):
  a=req.Request(root+'/v2/'+repo+'/'+typ+'/'+digest,headers={'Accept':'application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json','Authorization':'Bearer '+tok})
  body=op.open(a,timeout=60).read()
  assert 'sha256:'+sha(body)==digest
  return body
 m=json.loads(pull('manifests',meta['digest']))
 cfg=json.loads(pull('blobs',m['config']['digest']))
 assert cfg['architecture']=='amd64' and cfg['os']=='linux'
 total=0; found={}
 for i,x in enumerate(m['layers']):
  b=pull('blobs',x['digest'])
  total+=len(b)
  assert len(b)==x['size']
  raw=gzip.decompress(b) if b[:2]==bytes((31,139)) else b
  assert 'sha256:'+sha(raw)==cfg['rootfs']['diff_ids'][i]
  with tarfile.open(fileobj=io.BytesIO(raw))as tf:
   for item in tf:
    n=item.name.removeprefix('./')
    if n in c[s]['files']:
     assert item.isfile() and n not in found
     found[n]=sha(tf.extractfile(item).read())
 assert found==c[s]['files']
 out=dict(role=s,digest=meta['digest'],manifest_verified=True,config=m['config']['digest'],layers=[x['digest'] for x in m['layers']],compressed=total,inputs=found,entrypoint=cfg['config']['Entrypoint'],arch=cfg['architecture'],run={k:run[k] for k in ['runId','startTime','finishTime','status','agentConfiguration']},utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
 json.dump(out,(p/(s+'.verified')).open('x'),indent=2)
 print(s,out['digest'],total,flush=True)
