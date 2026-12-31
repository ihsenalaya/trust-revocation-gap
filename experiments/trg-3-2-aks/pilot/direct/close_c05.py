"""Private C05 archive validation and command inputs, no network calls."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
if hashlib.sha256((HERE/'parts.py').read_bytes()).hexdigest()!='adad86e98075acbd03922908d22cee8eaaebca647c5c84a2441298152ebf6d7a':
    raise ValueError('capture verifier changed')
from parts import load,need,identify,unpack,records,sha,read,save,RUN,UID,FILES

PIN={'close.sh':'f602d48d172bde11834e8d4b0b6f4385b8f1cccee584d2b79e41cbb256c7b557',
     'close-snapshot.sh':'ea0285c20a8d81f7132a8df78093b1e15e4cd764cdd9e7abf8beca05da37105d',
     'retire.sh':'ce4f0c3ac10339ff0731a22e21c95df48e76b2d9c0b5397dea753b7710e070df'}
BOUND={'settings.json','inventory.json','status.json','guard.json','agent-created.jsonl','driver.json'}
EXTRA={'transport.json','retry.json'}
SNAP=BOUND|EXTRA|{'closure.json','trg31-protected.json','trg31-controls.json','trg31-system.json',
    'assessment.json','journal.json','validatingwebhookconfigurations.admissionregistration.k8s.io.json',
    'clusterrolebindings.rbac.authorization.k8s.io.json','clusterroles.rbac.authorization.k8s.io.json'}

def checked_digest(data,pair):
    digest=sha(data)
    need(len(pair)==2 and all(x.lower()==digest for x in pair),'both archive copies must match')
    return digest

def private_inputs(d,ra,scope,digest):
    archive=read(ra/'capture.tgz',16*1024*1024)
    h=checked_digest(archive,digest)
    files=unpack(archive)
    identify(files)
    anchors={k:files[k] for k in BOUND}
    for key in ('settings.json','inventory.json'):
        need(read(d/key,512000)==anchors[key],'C05 inputs changed')
    settings=load(anchors['settings.json'])
    inv=load(anchors['inventory.json'])
    need(re.fullmatch(UID,scope) and scope==inv['cluster_uid'],'cluster UID')
    anchors['retry.json']=read(d/'retry.json',65536)
    retry=load(anchors['retry.json'])
    target=load(files['target.json'])['metadata']['uid']
    need(retry['scope']==RUN and retry['attempt']=='trg32-pilot-c-05' and
        retry['retry_of']=='trg32-pilot-c-04' and retry['prior_pins']=='retained-not-certified' and
        retry['agent']==settings['images']['agent'] and retry['journal_uid']==inv['journal_uid'] and
        target!=retry['prior_pod'] and re.fullmatch(UID,target),'C05 identity')
    anchors['transport.json']=read(ra/'transport.json',131072)
    report=load(anchors['transport.json'])
    inventory=read(ra/'parts.jsonl',131072)
    ids=records(inventory)
    rows=report['fragments']
    need(report['scope']=='private-capture-transport-only' and report['run']==RUN and
         report['capture_sha256']==h==ids[0]['sha256'] and report['manifest_sha256']==sha(files['SHA256SUMS']) and
         report['parts_sha256']==sha(inventory) and report['capture_bytes']==len(archive) and
         report['files']==len(FILES) and len(rows)==len(ids),'transport')
    offset=0
    for i,(ref,x) in enumerate(zip(ids,rows)):
        stop=offset+x['bytes']
        need(offset<stop<=len(archive) and x['index']==i and x['uid']==ref['uid'] and
             sha(archive[offset:stop])==x['part_sha256'],'fragment')
        offset=stop
    need(offset==len(archive),'fragment coverage')
    return h,anchors,target

def inspect(raw,anchors,copy):
    entries={}
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:') as t:
        for i,obj in enumerate(t):
            if i==0 and obj.isdir() and obj.name in ('.','./'):continue
            key=obj.name.removeprefix('./')
            need(obj.isreg() and not obj.issparse() and 0<obj.size<=350000 and
                 key in SNAP|{'SHA256SUMS'} and key not in entries,'unexpected snapshot member')
            entries[key]=t.extractfile(obj).read()
            need(len(entries[key])==obj.size,'short member')
        need(len(raw)>=t.offset+1024 and not raw[t.offset:].strip(b'\x00'),'snapshot truncation')
    need(set(entries)==SNAP|{'SHA256SUMS'},'incomplete snapshot')
    seen=set()
    for line in entries['SHA256SUMS'].decode('ascii').splitlines():
        h,name=line.split('  ')
        k=name.removeprefix('./')
        need(name=='./'+k and k in SNAP and k not in seen and sha(entries[k])==h,'snapshot checksum')
        seen.add(k)
    need(seen==SNAP and all(entries[k]==v for k,v in anchors.items()),'snapshot inputs changed')
    inv=load(entries['inventory.json'])
    doc=load(entries['closure.json'])
    guard=load(entries['guard.json'])
    meta=load(entries['validatingwebhookconfigurations.admissionregistration.k8s.io.json'])['metadata']
    need(meta['uid']==guard['uid'] and meta['resourceVersion']==guard['rv'] and
         load(entries['journal.json'])['metadata']['uid']==inv['journal_uid'] and
         load(entries['assessment.json'])['metadata']['uid']==inv['assessment_uid'] and
         doc==dict(run=RUN,stage='captured',purpose='withdraw-after-capture',archives_sha256=copy),
         'snapshot scope')
    return entries

def check_retire(data,copy,target):
    obj=load(data)
    need(type(obj.get('retire_exit')) is int and
         obj==dict(archives_sha256=copy,run=RUN,pod=target,retire_exit=0),'retirement not confirmed')

def prepare(o):
    d=o.directory.resolve(strict=True)
    ra=o.reassembled.resolve(strict=True)
    root=o.root32.resolve(strict=True)
    need((root/'pilot/direct').samefile(HERE),'private reader location')
    copy,anchors,target=private_inputs(d,ra,o.cluster_uid,o.copies)
    evidence=ra/'close-c05'
    evidence.mkdir(mode=0o700,exist_ok=True)
    need(not evidence.is_symlink() and evidence.resolve().parent==ra,'snapshot destination')
    stage=o.stage.lower()
    result=evidence/{'snapshot':'snapshot.tar','quiesce':'retire.json','access':'access.txt'}[stage]
    snap=evidence/'snapshot.tar'
    receipt=evidence/'retire.json'
    if o.finish:
        value=read(result,350000)
        out=dict(File=str(result),SHA256=sha(value),Stage=stage)
        if stage=='snapshot':
            out['ManifestSHA256']=sha(inspect(value,anchors,copy)['SHA256SUMS'])
        elif stage=='quiesce':
            check_retire(value,copy,target)
        else:
            need(value.strip()==b'verified withdrawal of named permissions; no namespace, journal, state or Secret removed',
                 'unexpected withdrawal response')
        return out
    need(not result.exists() and not result.is_symlink(),'output already exists, do not replay')
    env=dict(KUBE_SYSTEM_UID=o.cluster_uid,COPY_A_SHA256=copy,COPY_B_SHA256=copy)
    if stage=='snapshot':
        inputs=anchors
        command='bash close-snapshot.sh'
        scripts=[d/'close-snapshot.sh']
    else:
        raw=read(snap,350000)
        checked_digest(raw,o.snap)
        inputs=inspect(raw,anchors,copy)
        # Re-read each supplied copy digest before deriving the inner manifest digest.
        env['SNAP_A_SHA256']=env['SNAP_B_SHA256']=sha(inputs['SHA256SUMS'])
        command='bash close.sh '+stage
        scripts=[d/'close.sh',root/'pilot/retire.sh']
        if stage=='access':
            content=read(receipt,8192)
            env['RETIRE_A_SHA256']=env['RETIRE_B_SHA256']=checked_digest(content,o.retire)
            check_retire(content,copy,target)
            inputs['retire.json']=content
    for x in scripts:
        content=read(x,65536)
        need(sha(content)==PIN[x.name],'different withdrawal script')
        inputs[x.name]=content
    # Flatten only verified members. No symlink extraction or transfer of a secret object.
    folder=Path(tempfile.mkdtemp(dir=evidence,prefix='input-'+stage+'-'))
    paths=[]
    for name in sorted(inputs):
        p=folder/name
        save(p,inputs[name])
        paths.append(str(p))
    return dict(File=str(result),Files=paths,Command=' '.join(k+'='+v for k,v in env.items())+' '+command)

if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    for x in ('directory','reassembled','root32'):parser.add_argument('--'+x,type=Path,required=True)
    parser.add_argument('--cluster-uid',required=True)
    parser.add_argument('--stage',choices=('snapshot','quiesce','access'),required=True)
    parser.add_argument('--copies',nargs=2,required=True)
    for k in ('snap','retire'):parser.add_argument('--'+k,nargs=2,default=[])
    parser.add_argument('--finish',action='store_true')
    print(json.dumps(prepare(parser.parse_args())))
