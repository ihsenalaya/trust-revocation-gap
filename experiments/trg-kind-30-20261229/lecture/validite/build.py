"""Produit un layout OCI neuf. Aucun daemon ni téléchargement."""
import subprocess as sp,sys,hashlib,tarfile,io,json,os,tempfile,http.client
from pathlib import Path
src=Path(__file__).with_name('app.c')
def encode(o):return json.dumps(o,sort_keys=True,separators=(',',':')).encode()
def digest(s):return 'sha256:'+hashlib.sha256(s).hexdigest()
def build(dest,smoke=False):
 dest.mkdir(exist_ok=False);blobs=dest/'blobs'/'sha256';blobs.mkdir(parents=True)
 def put(data,media):
  d=digest(data);f=blobs/d[7:]
  if not f.exists():f.write_bytes(data)
  if digest(f.read_bytes())!=d:raise ValueError('blob')
  return dict(size=len(data),digest=d,mediaType='application/vnd.oci.image.'+media)
 out=[];info={}
 for i,name in enumerate(['ping','drain','descendant'],1):
  with tempfile.TemporaryDirectory()as tmp:
   path=Path(tmp)/'http'
   sp.run(['gcc','-O2','-static','-s','-Wl,--build-id=none',f'-DMODE={i}',str(src),'-o',str(path)],check=True)
   binary=path.read_bytes()
   if smoke:
    p=sp.Popen([str(path),'0'],stdout=sp.PIPE)
    try:
     port=int(p.stdout.readline())
     c=http.client.HTTPConnection('localhost',port,timeout=4)
     for _ in range(2 if i==2 else 1):
      c.request('GET','/');r=c.getresponse();data=r.read()
      if r.status!=200 or not [data==b'pong',data==b'done',len(data)==8][i-1]:raise ValueError('application')
     c.close()
    finally:
     p.terminate();p.stdout.close()
     if p.wait(timeout=4)!=0:raise ValueError('arrêt')
  f=io.BytesIO()
  with tarfile.open(fileobj=f,mode='w',format=tarfile.USTAR_FORMAT)as t:
   h=tarfile.TarInfo('http');h.mode=0o555;h.size=len(binary);t.addfile(h,io.BytesIO(binary))
  layer=put(f.getvalue(),'layer.v1.tar')
  cfg=put(encode(dict(architecture='amd64',os='linux',config=dict(User='65532',Entrypoint=['/http'],StopSignal='SIGTERM'),rootfs=dict(type='layers',diff_ids=[layer['digest']]))),'config.v1+json')
  manifest=put(encode(dict(schemaVersion=2,mediaType='application/vnd.oci.image.manifest.v1+json',config=cfg,layers=[layer])),'manifest.v1+json')
  manifest['annotations']={'org.opencontainers.image.ref.name':name}
  out.append(manifest)
  info[name]=dict(executable=digest(binary),config=cfg['digest'],manifest=manifest['digest'],layer=layer['digest'])
 (dest/'oci-layout').write_bytes(encode({'imageLayoutVersion':'1.0.0'}))
 (dest/'index.json').write_bytes(encode(dict(schemaVersion=2,manifests=out)))
 return dict(applications=info,index=digest((dest/'index.json').read_bytes()),gcc=sp.check_output(['gcc','-dumpfullversion'],text=True).strip(),source=digest(src.read_bytes()))
if __name__=='__main__':print(json.dumps(build(Path(sys.argv[1]),'--smoke'in sys.argv),indent=2))
