"""Synthetic fixtures only, using isolated CLI responses. No client or network access."""
from pathlib import Path
import base64
import hashlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import uuid
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import parts as q
uid=lambda s:str(uuid.uuid5(uuid.NAMESPACE_DNS,s))
data=lambda v:json.dumps(v,sort_keys=True).encode()


def cli():
    p=sys.argv[1:]
    if p[0].startswith('--request-timeout'):p=p[1:]
    if p[0]=='-n':p=p[2:]
    op,key,name,*tail=p
    assert op=='get'
    if key=='namespace' and name=='kube-system':
        return print(uid('cluster'))
    if key=='namespace':
        return print(json.dumps(dict(metadata=dict(uid=uid('sys'),labels={'trg32.io/pilot':q.RUN}))))
    assert key=='configmap'
    if name==q.RUN:return print(json.dumps(dict(metadata=dict(uid=uid('journal')))))
    rows=q.records(Path('parts.jsonl').read_bytes())
    entry,=[r for r in rows if r['name']==name]
    ix=entry['index']
    meta=dict(namespace='trg31-system',name=name,uid=uid('other') if os.getenv('BAD') else entry['uid'],
              labels={'trg32.io/pilot':q.RUN},annotations={'trg32.io/archive-sha256':entry['sha256'],
              'trg32.io/part':str(ix),'trg32.io/parts':str(len(rows))})
    print(json.dumps(dict(kind='ConfigMap',metadata=meta,immutable=True,data=dict(part=Path(str(ix)+'.b64').read_text()))))


def fixture(d):
    files={x:b'{}\n' for x in q.FILES}
    s=dict(run=q.RUN,nodes=['test'],backend='C',action='quarantine',placement='intra')
    i=dict(run=q.RUN,nodes=['test'],cluster_uid=uid('cluster'),system_uid=uid('sys'),journal_uid=uid('journal'))
    (d/'inventory.json').write_bytes(data(i))
    files['inventory.json']=data(i)
    files['settings.json']=data(s)
    for k,n in [('target','target'),('agent','agent'),('journal','journal')]:
        files[k+'.json']=data(dict(metadata=dict(uid=uid(n))))
    for k,state in [('status','activated'),('driver','issued')]:
        files[k+'.json']=data(dict(run=q.RUN,stage=state,exit=0))
    files['np.json']=b''
    files['agent-created.jsonl']=b''.join(data(dict(name=q.RUN+'-'+k,uid=uid(k),target_uid=uid('target')))+b'\n' for k in ('agent','retire'))
    files['client.jsonl']=base64.b64encode(random.Random(35).randbytes(301000))
    files['SHA256SUMS']=b''.join((q.sha(v)+'  ./'+k+'\n').encode() for k,v in files.items())
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode='w:gz') as t:
        for name,raw in files.items():
            info=tarfile.TarInfo('./'+name)
            info.size=len(raw)
            t.addfile(info,io.BytesIO(raw))
    raw=buf.getvalue()
    b=base64.b64encode(raw)
    n=(len(b)+319999)//320000
    items=[]
    for ix in range(n):
        (d/(str(ix)+'.b64')).write_bytes(b[ix*320000:(ix+1)*320000])
        items.append(dict(kind='trg32-private-tgz',name=q.RUN+'-archive-'+str(ix),namespace='trg31-system',
                          uid=uid('part'+str(ix)),sha256=q.sha(raw),index=ix,parts=n))
    (d/'parts.jsonl').write_bytes(b''.join(data(x)+b'\n' for x in items))
    return raw,files,items


class Test(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root=Path(td.name)
        self.arc,self.files,self.items=fixture(self.root)

    def test_roundtrip(self):
        d=self.root/'target'
        q.process(self.root,d)
        self.assertEqual(self.arc,(d/'capture.tgz').read_bytes())
        self.assertEqual({x.name:x.read_bytes() for x in (d/'capture').iterdir()},self.files)
        self.assertRaises(FileExistsError,q.process,self.root,d)

    def test_transport(self):
        root=self.root
        for key in ('bash','jq'):(root/key).symlink_to(shutil.which(key))
        f=root/'kubectl'
        f.write_text("#!/bin/sh\nexec "+sys.executable+" -I -B '"+str(Path(__file__).resolve())+"' \"$@\"\n")
        f.chmod(0o700)
        env=dict(PATH=str(root),KUBE_SYSTEM_UID=uid('cluster'),FAKE='1')
        if 'LD_LIBRARY_PATH' in os.environ:env['LD_LIBRARY_PATH']=os.environ['LD_LIBRARY_PATH']
        def call(n):
            return subprocess.run([shutil.which('bash'),str(HERE/'read-part.sh'),str(n)],cwd=root,env=env,capture_output=True,timeout=40)
        for ix in range(len(self.items)):
            p=call(ix)
            self.assertEqual(p.returncode,0,p.stderr[-100:])
            self.assertEqual(p.stdout.rstrip(b'\n'),(root/(str(ix)+'.b64')).read_bytes())
        env['BAD']='1'
        other=call(0)
        self.assertNotEqual(other.returncode,0)
        self.assertFalse(other.stdout)

    def test_reject(self):
        self.assertRaises(ValueError,q.unpack,self.arc+b'A')
        self.assertRaises(ValueError,q.unpack,self.arc[:-3])
        self.assertRaises(ValueError,q.records,b'\n'.join(data(x) for x in self.items[::-1]))
        self.items[-1]['uid']=self.items[0]['uid']
        self.assertRaises(ValueError,q.records,b'\n'.join(data(x) for x in self.items))
        f=self.root/'0.b64'
        f.write_bytes(b'AAAA'+f.read_bytes()[4:])
        self.assertRaises(ValueError,q.assemble,self.root)
        (self.root/'bad.b64').write_bytes(b'AAAA')
        self.assertRaises(ValueError,q.assemble,self.root)


if __name__=='__main__':
    if os.getenv('FAKE'):cli()
    else:unittest.main()

