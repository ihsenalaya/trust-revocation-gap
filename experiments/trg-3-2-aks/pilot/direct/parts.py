"""Reassemble a private C04 archive, without trusting the archive paths or its checksums alone."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tarfile
import zlib

RUN='trg32-pilot-c-02'
UID=r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}'
MAX=128*1024*1024
ROLES=('client','target','witness','observer','source','webhook','controller','agent')
FILES={'settings.json','inventory.json','status.json','agent-created.jsonl','driver.json','plan.json','guard.json',
       'journal.json','trg31-anchor.json','trg31-decision.json','assessment.json','np.json','cnp.json'}
FILES.update(role+'.'+ext for role in ROLES for ext in ('json','jsonl'))
sha=lambda b:hashlib.sha256(b).hexdigest()


def need(ok,msg):
    if not ok:raise ValueError(msg)


def unique(pairs):
    out=dict(pairs)
    need(len(out)==len(pairs),'duplicate JSON key')
    return out


def load(raw):
    return json.loads(raw,object_pairs_hook=unique)


def read(path,maximum):
    need(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=maximum,'missing or invalid file')
    return path.read_bytes()


def records(raw):
    rows=[load(line) for line in raw.splitlines()]
    n=len(rows)
    need(1<=n<=40,'part count')
    for ix,r in enumerate(rows):
        need(set(r)==set('kind name namespace uid sha256 index parts'.split()) and
             r['kind']=='trg32-private-tgz' and r['name']==RUN+'-archive-'+str(ix) and
             r['namespace']=='trg31-system' and re.fullmatch(UID,r['uid']) and
             type(r['index']) is int and r['index']==ix and type(r['parts']) is int and r['parts']==n and
             re.fullmatch('[a-f0-9]{64}',r['sha256']),'part identities')
    need(len({x['sha256'] for x in rows})==1 and len({x['uid'] for x in rows})==n,'mixed or repeated receipt')
    return rows


def assemble(root):
    raw=read(root/'parts.jsonl',128*1024)
    rows=records(raw)
    need({p.name for p in root.glob('*.b64')}=={str(n)+'.b64' for n in range(len(rows))},'missing or extra fragments')
    out=bytearray()
    inventory=[]
    for ix,row in enumerate(rows):
        part=read(root/(str(ix)+'.b64'),320008).removesuffix(b'\n').removesuffix(b'\r')
        need(0<len(part)<=320000 and (ix==len(rows)-1 or (len(part)==320000 and b'=' not in part)),'fragment size')
        b=base64.b64decode(part,validate=True)
        need(base64.b64encode(b)==part,'base64 mismatch')
        out.extend(b)
        inventory.append(dict(index=ix,uid=row['uid'],bytes=len(b),part_sha256=sha(b)))
    need(sha(out)==rows[0]['sha256'],'archive digest mismatch')
    return bytes(out),raw,inventory


def unpack(body):
    dec=zlib.decompressobj(31)
    raw=dec.decompress(body,MAX+1)
    need(0<len(raw)<=MAX and dec.eof and not dec.unused_data and not dec.unconsumed_tail,'broken gzip')
    found={}
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:') as t:
        for index,h in enumerate(t):
            if index==0 and h.isdir() and h.name in ('.','./'):continue
            name=h.name.removeprefix('./')
            need(h.isreg() and not h.issparse() and name not in found and
                 name in FILES|{'SHA256SUMS'} and 0<=h.size<=MAX,'unexpected archive member')
            found[name]=t.extractfile(h).read()
            need(len(found[name])==h.size,'short member')
        need(len(raw)>=t.offset+1024 and not raw[t.offset:].strip(b'\0'),'trailing data')
    need(set(found)==FILES|{'SHA256SUMS'},'incomplete archive')
    seen=set()
    for entry in found['SHA256SUMS'].decode('ascii').splitlines():
        h,path=entry.split('  ')
        name=path.removeprefix('./')
        need(name in FILES and name not in seen and sha(found[name])==h,'member checksum mismatch')
        seen.add(name)
    need(seen==FILES,'incomplete checksums')
    return found


def identify(found):
    cfg=load(found['settings.json'])
    inv=load(found['inventory.json'])
    st=load(found['status.json'])
    dr=load(found['driver.json'])
    j=load(found['journal.json'])
    owned=[load(s) for s in found['agent-created.jsonl'].splitlines()]
    need(cfg['run']==inv['run']==st['run']==dr['run']==RUN and cfg['backend']=='C' and
        cfg['action']=='quarantine' and cfg['placement']=='intra' and cfg['nodes']==inv['nodes'] and
        j['metadata']['uid']==inv['journal_uid'] and st['stage']=='activated' and st['exit']==0 and
        dr['stage']=='issued' and dr['exit']==0,'scope mismatch')
    need(len(owned)==2 and [r['name'] for r in owned]==[RUN+'-agent',RUN+'-retire'] and
        len({x['uid'] for x in owned})==2 and all(re.fullmatch(UID,x['uid']) for x in owned) and
        all(x['target_uid']==load(found['target.json'])['metadata']['uid'] for x in owned) and
        owned[0]['uid']==load(found['agent.json'])['metadata']['uid'],'agent binding')


def save(f,body):
    with f.open('xb') as out:
        out.write(body)
        out.flush()
        os.fsync(out.fileno())
    need(f.read_bytes()==body,'local readback')


def process(root,dest):
    archive,raw,members=assemble(root)
    files=unpack(archive)
    identify(files)
    receipt=dict(scope='private-capture-transport-only',run=RUN,capture_sha256=sha(archive),
        capture_bytes=len(archive),manifest_sha256=sha(files['SHA256SUMS']),parts_sha256=sha(raw),
        fragments=members,files=len(FILES))
    dest.mkdir(mode=0o700,parents=False,exist_ok=False)
    save(dest/'capture.tgz',archive)
    save(dest/'parts.jsonl',raw)
    (dest/'capture').mkdir(mode=0o700)
    for name,value in files.items():save(dest/'capture'/name,value)
    save(dest/'transport.json',(json.dumps(receipt,sort_keys=True)+'\n').encode())
    return {k:v for k,v in receipt.items() if k!='fragments'}


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('parts',type=Path)
    parser.add_argument('dest',type=Path)
    o=parser.parse_args()
    print(json.dumps(process(o.parts,o.dest),sort_keys=True))

