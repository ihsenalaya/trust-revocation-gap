"""Verify the exact 80-image OCI bundle. Optional ACR upload by digest under a dedicated group."""
import argparse,sys,os,tarfile,hashlib,subprocess as sp,shutil,json,urllib.parse as url,urllib.request as req,urllib.error as err
from pathlib import Path
C=Path(__file__).resolve().parents[1]
NAME=os.environ.get('TRG_REGISTRY_NAME','')
RG=os.environ.get('TRG_RESOURCE_GROUP','')
TAG='campaign='+C.name
def check(b,why):
    if not b: raise RuntimeError(why)
def digest(b):return 'sha256:'+hashlib.sha256(b).hexdigest()
def bundle():
    package=C/'tmp/images.oci.tar'
    check(package.resolve()==package and digest(package.read_bytes())==json.loads((C/'inventory/images-verified.json').read_text())['archive'],'archive mismatch')
    images=json.loads((C/'inventory/images.json').read_text())
    with tarfile.open(package,'r') as src:
        def data(desc):
            b=src.extractfile('blobs/'+desc['digest'].replace(':','/')).read()
            check(digest(b)==desc['digest'] and len(b)==desc['size'],'digest mismatch')
            return b
        manifests=json.load(src.extractfile('index.json'))['manifests']
        layers={};docs={}
        for d in manifests:
            raw=data(d);doc=json.loads(raw)
            check(images['trg.invalid/trg@'+d['digest']]==[d['digest'],doc['config']['digest']],'unverified config')
            for component in [*doc['layers'],doc['config']]:
                layers[component['digest']]=data(component)
            docs[d['annotations']['org.opencontainers.image.ref.name']]=raw
        check(len(docs)==80 and len(layers)==81,'wrong population')
        return docs,layers
def account():
    check(NAME and RG,'TRG_REGISTRY_NAME and TRG_RESOURCE_GROUP required')
    def run(*args):
        p=sp.run([shutil.which('az'),*args,'--only-show-errors','-o','json'],capture_output=True,timeout=420)
        check(p.returncode==0,'Azure CLI failed: '+' '.join(args[:2]))
        try:return json.loads(p.stdout or b'null')
        except UnicodeDecodeError:return json.loads(p.stdout.decode('cp1252'))
    accounts=run('account','list','--query','[].{id:id,name:name,state:state}')
    choices=[r['id'] for r in accounts if r['state']=='Enabled' and r['name']==os.environ['TRG_SUBSCRIPTION_NAME']]
    check(len(choices)==1,'ambiguous subscription')
    return lambda *args:run(*args,'--subscription',choices[0])
def create(az):
    check(az('group','exists','--name',RG) is False,'group conflict')
    check(az('acr','check-name','--name',NAME)['nameAvailable'],'name conflict')
    az('group','create','-n',RG,'-l','eastus','--tags',TAG)
    az('acr','create','--name',NAME,'-g',RG,'--sku','Basic','--admin-enabled','false','--tags',TAG)
def owned(az):
    check(az('group','show','-n',RG)['tags'].get('campaign')==C.name,'wrong group')
    r=az('acr','show','-n',NAME,'-g',RG)
    check(r['tags'].get('campaign')==C.name and r['sku']['name']=='Basic' and
          not r['adminUserEnabled'] and not r.get('anonymousPullEnabled') and r['loginServer']==NAME+'.azurecr.io','wrong registry')
    return r
def upload(az,docs,layers):
    host=owned(az)['loginServer']
    origin='https://'+host
    repository='trg'
    base=origin+'/v2/'+repository
    refresh=az('acr','login','--name',NAME,'--expose-token')['accessToken']
    params=url.urlencode(dict(grant_type='refresh_token',service=host,scope='repository:trg:pull,push',refresh_token=refresh))
    with req.urlopen(origin+'/oauth2/token',params.encode(),timeout=30) as f: token=json.load(f)['access_token']
    class NoRedirect(req.HTTPRedirectHandler):
        def redirect_request(self,*a):return None
    client=req.build_opener(NoRedirect())
    def api(method,location,data=None,typ='application/octet-stream'):
        check(location.startswith(origin+'/v2/trg/'),'untrusted location')
        headers={'Authorization':'Bearer '+token,'Content-Type':typ,'Accept':'application/vnd.oci.image.manifest.v1+json'}
        with client.open(req.Request(location,data,headers,method=method),timeout=45) as f:return f.headers,f.read()
    import concurrent.futures
    def layer(item):
        dg,body=item
        try:api('HEAD',base+'/blobs/'+dg);return
        except err.HTTPError as e:
            if e.code!=404:raise
        headers,_=api('POST',base+'/blobs/uploads/',b'')
        loc=url.urljoin(origin,headers['Location'])
        headers,_=api('PUT',loc+('&' if '?' in loc else '?')+url.urlencode({'digest':dg}),body)
        check(headers.get('Docker-Content-Digest')==dg,'blob mismatch')
    def send(item):
        tag,body=item
        loc=base+'/manifests/'+tag
        api('PUT',loc,body,'application/vnd.oci.image.manifest.v1+json')
        headers,raw=api('GET',loc)
        check(digest(body)==digest(raw)==headers.get('Docker-Content-Digest'),'remote manifest mismatch')
        return tag,digest(raw)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(layer,layers.items()))
        print('81 blobs verified',flush=True)
        receipts=dict(pool.map(send,docs.items()))
    print(len(receipts),'manifests verified',flush=True)
    (C/'inventory/acr-receipts.json').write_text(json.dumps(receipts,indent=2))
def cleanup(az):
    group=az('group','show','-n',RG)
    check(group['tags'].get('campaign')==C.name,'wrong group')
    resources=az('resource','list','-g',RG)
    if resources:
        r=owned(az)
        check([x['id'].lower() for x in resources]==[r['id'].lower()],'other resources present')
        az('acr','delete','--name',NAME,'--resource-group',RG,'--yes')
    check(not az('resource','list','-g',RG),'group not empty')
    az('group','delete','--name',RG,'--yes')
    check(az('group','exists','--name',RG) is False,'not removed')
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['verify','create','upload','cleanup'])
    args=p.parse_args()
    if args.action=='verify':
        m,b=bundle()
        print('local OCI verified',len(m),'manifests',len(b),'blobs')
    else:
        try:
            if args.action=='upload':upload(account(),*bundle())
            elif args.action=='create':create(account())
            else:cleanup(account())
        except Exception as e:
            print('registry operation failed',type(e).__name__,getattr(e,'code',''),str(e) if isinstance(e,RuntimeError) else '')
            sys.exit(1)
