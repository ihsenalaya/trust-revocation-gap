"""Vérification OCI indépendante, sans chargement, puis sondes TCP extraites, hors cluster."""
import hashlib,io,json,os,subprocess,sys,tarfile,tempfile
from pathlib import Path
src=Path(__file__).resolve().parents[1]
def need(ok):
    if not ok:raise ValueError('OCI or file mismatch')
def check(layout,receipt,work):
    def data(desc):
        f=layout/'blobs'/'sha256'/desc['digest'].split(':')[1]
        z=f.read_bytes()
        need(len(z)==desc['size'] and 'sha256:'+hashlib.sha256(z).hexdigest()==desc['digest'])
        return z
    index=(layout/'index.json').read_bytes()
    need(hashlib.sha256(index).hexdigest()==receipt['index'])
    names=set()
    for entry in json.loads(index)['manifests']:
        s=entry['annotations']['io.containerd.image.name']
        n=s.rsplit('/',1)[1].split(':')[0]
        need(n not in names and s[:-4]+'@'+entry['digest']==receipt['images'][n])
        names.add(n)
        m=json.loads(data(entry))
        cfg=json.loads(data(m['config']))
        need(m['config']['digest']==receipt['configs'][n])
        items={}
        import gzip
        for desc,diff in zip(m['layers'],cfg['rootfs']['diff_ids'],strict=True):
            raw=gzip.decompress(data(desc))
            need(diff=='sha256:'+hashlib.sha256(raw).hexdigest())
            with tarfile.open(fileobj=io.BytesIO(raw)) as t:
                for f in t:
                    need(f.isfile() and not f.name.startswith('/') and '..' not in f.name.split('/') and f.name not in items)
                    items[f.name]=t.extractfile(f).read()
                    if n=='probe':
                        dest=work/f.name
                        dest.parent.mkdir(parents=True,exist_ok=True)
                        dest.write_bytes(items[f.name])
                        dest.chmod(f.mode)
        ep=cfg['config']['Entrypoint']
        need(ep[0][1:] in items and (cfg['config']['User']=='0:0')==(n=='agent'))
        if n in ('observer','probe'):
            need(ep==['/usr/bin/python3','-I','-B','-S','/opt/trg31/'+n+'.py'])
            for mod in (n,'evidence'):
                need(items['opt/trg31/'+mod+'.py']==(src/'verifier'/(mod+'.py')).read_bytes())
    need(names==set(receipt['images']) and len(names)==8)
    print('OCI 8/8, descriptors, diff IDs, entrypoints, layers')
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)
        check(Path(sys.argv[1]),json.loads(Path(sys.argv[2]).read_bytes()),path)
        if '--loopback' in sys.argv:
            # Only on binaries just built from trusted local inputs.
            py=path/'usr/bin/python3'
            subprocess.run([py,'-I','-B','-S','-c','import sys,ssl,http.client,pathlib,socket;assert pathlib.Path(sys.executable).absolute().parents[1]==pathlib.Path(sys.base_prefix)'],check=True)
            folder=path/'opt/trg31'
            for mod in ('loopback.py','verify.py','observer.py','project.py'):(folder/mod).write_bytes((src/'verifier'/mod).read_bytes())
            subprocess.run([py,'-I','-B','-S',folder/'loopback.py'],check=True)
