"""Vérification en flux, aucune installation. Les références portent sur deux versions de laboratoire."""
import base64,hashlib,json,re,subprocess,sys
from pathlib import Path
INDEX={'v1.12.0':'e6b8de175acda6ca913891f0f727bca4527e797d52688cbe9fec9040d6f6b6fa',
       'v1.12.1':'d2fbc4ec70d8aa2050dd91a91506e998765e86c96f32cffb56c503c9c34eed5b'}
REPO='registry.k8s.io/ingress-nginx/controller'
BASE='https://registry.k8s.io/v2/ingress-nginx/controller/'
IDENTITY='krel-trust@k8s-releng-prod.iam.gserviceaccount.com'
ISSUER='https://accounts.google.com'
COSIGN='783b5d6c74105401c63946c68d9b2a4e1aab3c8abce043e06b8510b02b623ec9'
def need(b):
    if not b:raise ValueError('image, signature or platform mismatch')
def sha(b):return hashlib.sha256(b).hexdigest()
def get(url,desc=None,keep=True):
    cmd=['curl','-fsSL','--proto','=https','--proto-redir','=https','--max-time','90',
         '-H','Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, */*',url]
    h=hashlib.sha256()
    size=0
    data=[]
    with subprocess.Popen(cmd,stdout=subprocess.PIPE)as p:
        for chunk in iter(lambda:p.stdout.read(65536),b''):
            h.update(chunk)
            size+=len(chunk)
            if keep:
                need(size<16*1024**2)
                data.append(chunk)
        need(p.wait()==0)
    if desc:
        need('sha256:'+h.hexdigest()==desc['digest']and desc.get('size',size)==size)
    return b''.join(data)
def fetch(v,cosign,root,all_layers):
    need(sha(cosign.read_bytes())==COSIGN)
    link=f'https://raw.githubusercontent.com/kubernetes/ingress-nginx/controller-{v}/deploy/static/provider/kind/deploy.yaml'
    spec=get(link)
    index='sha256:'+INDEX[v]
    need(f'image: {REPO}:{v}@{index}'.encode()in spec)
    cmd=[str(cosign.resolve()),'verify','--certificate-identity',IDENTITY,'--certificate-oidc-issuer',ISSUER,REPO+'@'+index]
    out=subprocess.run(cmd,capture_output=True,check=True)
    sig=json.loads(out.stdout)
    need(len(sig)>0 and all(x['critical']['image']['docker-manifest-digest']==index and x['critical']['identity']['docker-reference']==REPO for x in sig))
    msg=out.stderr.decode()
    need('transparency log' in msg and 'certificate' in msg)
    meta=get(BASE+'manifests/'+index,dict(digest=index))
    (root/(v+'.index.json')).write_bytes(meta)
    entries=[x for x in json.loads(meta)['manifests'] if x['platform']['os']=='linux' and x['platform']['architecture']=='amd64']
    need(len(entries)==1)
    raw=get(BASE+'manifests/'+entries[0]['digest'],entries[0])
    (root/(v+'.amd64.json')).write_bytes(raw)
    m=json.loads(raw)
    cfg=json.loads(get(BASE+'blobs/'+m['config']['digest'],m['config']))
    need(cfg['os']=='linux'and cfg['architecture']=='amd64')
    report=dict(version=v,repository=REPO,source=link,source_sha256=sha(spec),index=index,manifest=entries[0]['digest'],
          config=m['config']['digest'],runtimeID=None,entrypoint=cfg['config'].get('Entrypoint'),cosign=dict(code=0,
          binary_sha256=COSIGN,issuer=ISSUER,identity=IDENTITY,rekor_bundle=True,claims_sha256=sha(out.stdout)),
          signature_scope='upstream OCI index',layers=[],all_layers_checked=False)
    if all_layers:
        for x in m['layers']:
            get(BASE+'blobs/'+x['digest'],x,False)
            report['layers'].append(x['digest'])
    report['all_layers_checked']=bool(all_layers and report['layers'])
    return report
def verify(d):
    for v in INDEX:
        x=json.loads((d/(v+'.json')).read_bytes())
        i=(d/(v+'.index.json')).read_bytes()
        m=(d/(v+'.amd64.json')).read_bytes()
        need(x['index']=='sha256:'+sha(i)=='sha256:'+INDEX[v])
        entries=[r for r in json.loads(i)['manifests']if r['platform']['os']=='linux'and r['platform']['architecture']=='amd64']
        need(len(entries)==1 and entries[0]['digest']==x['manifest']=='sha256:'+sha(m)and entries[0]['size']==len(m))
        need(x['config']==json.loads(m)['config']['digest'] and x['runtimeID']is None and x['cosign']['code']==0)
        if x['all_layers_checked']:need(x['layers']==[r['digest']for r in json.loads(m)['layers']])
    print('OCI descriptors match. Signature verification requires the online subcommand.')
if __name__=='__main__':
    if len(sys.argv)==1:verify(Path(__file__).parent)
    else:
        _,op,binary,out=sys.argv
        need(op in ('--online','--metadata'))
        d=Path(out)
        d.mkdir()
        for v in INDEX:
            z=fetch(v,Path(binary),d,op=='--online')
            (d/(v+'.json')).write_text(json.dumps(z,indent=2)+'\n')
            print(v,z['manifest'],len(z['layers']))
        verify(d)
