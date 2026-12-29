"""Assemble un index OCI local sans registre, daemon ou couche utilisateur.
Entrées de confiance uniquement. Linux x86_64 et Python autonome 3.12."""
import gzip,hashlib,io,json,platform,re,subprocess,sys,sysconfig,tarfile
from pathlib import Path
from functools import lru_cache
def need(test,s='integrity'):
    if not test:raise ValueError(s)
def h(b):return hashlib.sha256(b).hexdigest()
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
media='application/vnd.oci.image.'
def read(p):
    b=p.read_bytes()
    need(b[:4]==b'\x7fELF',p.name)
    return b
def build(src,ctrl,util,agent,out):
    need(sys.version_info[:2]==(3,12) and platform.machine()=='x86_64' and platform.system()=='Linux')
    out.mkdir(mode=0o700)
    blobs=out/'blobs'/'sha256'
    blobs.mkdir(parents=True)
    index={'schemaVersion':2,'mediaType':media+'index.v1+json','manifests':[]}
    def store(b,t):
        key=h(b)
        p=blobs/key
        if not p.exists():p.write_bytes(b)
        need(p.read_bytes()==b)
        return dict(mediaType=media+t,digest='sha256:'+key,size=len(b))
    def layer(data):
        buf=io.BytesIO()
        with tarfile.open(fileobj=buf,mode='w',format=tarfile.GNU_FORMAT) as tar:
            for n,v in sorted(data.items()):
                need('..' not in n.split('/') and not n.startswith('/'))
                a=tarfile.TarInfo(n)
                a.size=len(v)
                a.mode=0o555 if v.startswith(b'\x7fELF') and not n.endswith('.o') else 0o444
                tar.addfile(a,io.BytesIO(v))
        b=buf.getvalue()
        compressed=gzip.compress(b,compresslevel=2,mtime=0)
        need(gzip.decompress(compressed)==b)
        return store(compressed,'layer.v1.tar+gzip'),'sha256:'+h(b)
    images={}
    configs={}
    def add(name,layers,entry,user='10001:10001'):
        c=dict(architecture='amd64',os='linux',config=dict(User=user,Entrypoint=entry),
               rootfs=dict(type='layers',diff_ids=[d for _,d in layers]))
        cfg=store(js(c),'config.v1+json')
        m=dict(schemaVersion=2,mediaType=media+'manifest.v1+json',config=cfg,layers=[s for s,_ in layers])
        info=store(js(m),'manifest.v1+json')
        repo='localhost/trg31/'+name
        info['annotations']={'org.opencontainers.image.ref.name':repo+':v31','io.containerd.image.name':repo+':v31'}
        info['platform']=dict(architecture='amd64',os='linux')
        index['manifests'].append(info)
        images[name]=repo+'@'+info['digest']
        configs[name]=cfg['digest']
    for name,file in [('native','A-t0'),('controller','BC')]:
        add(name,[layer({'controller':read(ctrl/file)})],['/controller'])
    tool=layer({'trg31':read(util/'trg31')})
    for name in ('webhook','source','gate'):
        add(name,[tool],['/trg31']+(['gate'] if name=='gate' else []))
    add('agent',[layer({n:read(agent/n)for n in ('trg-agent','trg31.o')})],['/trg-agent'],'0:0')
    # No site-packages, user files, configuration, SSH material or local trust anchors.
    std=Path(sysconfig.get_path('stdlib')).resolve()
    exe=Path(sys.executable).resolve()
    need(std==exe.parents[1]/'lib/python3.12')
    py={'usr/bin/python3':read(exe)}
    ds=[exe]
    for p in sorted(std.rglob('*')):
        r=p.relative_to(std)
        if set(r.parts)&{'__pycache__','test','tests','site-packages','ensurepip','idlelib','venv','tkinter','turtledemo'}:continue
        if p.name.split('.')[0] in ('_curses','_curses_panel','_tkinter','readline'):continue
        if p.suffix=='.py' or (r.parts[0]=='lib-dynload' and p.suffix=='.so'):
            need(not p.is_symlink() and p.resolve().is_relative_to(std))
            py['usr/lib/python3.12/'+str(r)]=p.read_bytes()
            if p.suffix=='.so':ds.append(p)
    for p in ds:
        info=subprocess.check_output(['ldd',p],text=True)
        need('not found' not in info and 'libpython' not in info,'requires standalone build')
        for n in re.findall(r'(/[^ \n]+)\s+\(0x',info):
            need(n.startswith(('/lib/','/lib64/','/usr/lib/')),Path(n).name)
            py[n[1:]]=read(Path(n))
    common=layer(py)
    for name in ('probe','observer'):
        code=layer({'opt/trg31/'+n+'.py':(src/'verifier'/(n+'.py')).read_bytes() for n in ('evidence',name)})
        add(name,[common,code],['/usr/bin/python3','-I','-B','-S','/opt/trg31/'+name+'.py'])
    (out/'oci-layout').write_bytes(js({'imageLayoutVersion':'1.0.0'}))
    (out/'index.json').write_bytes(js(index))
    print(json.dumps(dict(images=images,configs=configs,files=len(list(blobs.iterdir())),
        size=sum(p.stat().st_size for p in blobs.iterdir()),index=h(js(index)),loaded=False),indent=2))
if __name__=='__main__':build(Path(__file__).resolve().parents[1],*map(Path,sys.argv[1:]))
