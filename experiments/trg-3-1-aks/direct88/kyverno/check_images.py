"""Verify public OCI manifest bytes and descriptors without writing tokens or fetching layers."""
from pathlib import Path
import json
import hashlib
import urllib.request as req


class NoRedirect(req.HTTPRedirectHandler):
    def redirect_request(self,*a):
        raise ValueError("registry redirect")


request=req.build_opener(NoRedirect()).open
pins=json.loads(Path(__file__).with_name("images.json").read_bytes())


def require(ok):
    if not ok:raise ValueError("OCI evidence")


import json, hashlib, urllib.request as req
def sha(x):return "sha256:"+hashlib.sha256(x).hexdigest()
for name in ('kyverno','kyvernopre'):
 host='reg.kyverno.io'
 with request('https://ghcr.io/token?service=ghcr.io&scope=repository:kyverno/'+name+':pull',timeout=12) as res:
  token=json.load(res)["token"]
 def get(ref):
  addr='https://'+host+'/v2/kyverno/'+name+'/manifests/'+ref
  headers={'Accept':'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json','Authorization':'Bearer '+token}
  with request(req.Request(addr,headers=headers),timeout=10) as f:
   require(f.url==addr)
   b=f.read()
   require(sha(b)==f.headers["Docker-Content-Digest"])
   return json.loads(b),sha(b)
 index,h=get('v1.20.0')
 desc,=(d for d in index["manifests"] if d.get("platform",{}).get("os")=="linux" and d['platform']['architecture']=='amd64')
 manifest,x=get(desc["digest"])
 require(x==desc["digest"])
 require(dict(index=h,amd64=x,config=manifest["config"]["digest"],layers_bytes=sum(l["size"] for l in manifest["layers"]))==pins[name])
 print(name,h,x,manifest["config"]["digest"],sum(l['size'] for l in manifest['layers']))
 host='ghcr.io'
 require(get('v1.20.0')[1]==h and get(x)[1]==x)
 print('match GHCR')

