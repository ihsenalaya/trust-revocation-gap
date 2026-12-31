"""Read snapshot and close only the synthetic C04 fixture. No external API or real kernel."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from test_withdraw import uid,read,write,output,cli as fallback


def transport():
    args=sys.argv[1:]
    if args[0].startswith('--request-timeout'):args=args[1:]
    ns=''
    if args[0]=='-n':ns,args=args[1],args[2:]
    op,key,*rest=args
    db=read('db')
    i=read('inventory.json')
    if op=='exec':
        assert ns=='trg31-system' and key==i['run']+'-retire' and rest==[
            '-c','retire','--','/trg-agent','retire',uid('pod'),i['namespace_uid']]
        assert not any(x['kind']=='Pod' and x['metadata']['uid'] in (uid('pod'),uid('agent')) for x in db)
        Path('retirement-checked').touch()
        return
    if op=='get':
        if key=='namespace' and 'jsonpath={.metadata.uid}' in rest:
            return print(i[{'kube-system':'cluster_uid','trg31-system':'system_uid','trg31-protected':'namespace_uid'}[rest[0]]])
        if key=='node':
            return output(dict(metadata=dict(uid=i['node_uids'][0],labels={'kubernetes.io/hostname':i['nodes'][0]}),
                               status=dict(nodeInfo=dict(bootID=i['boots'][0]))))
        if key in ('pods','pod'):
            found=[p for p in db if p['kind']=='Pod' and p['metadata']['namespace']==ns]
            if key=='pod':
                found=[p for p in found if p['metadata']['name']==rest[0]]
                if not found:
                    assert '--ignore-not-found' in rest
                    return
            if 'name' in rest:
                if '-l' in rest:found=[x for x in found if x['metadata'].get('labels',{}).get('app.kubernetes.io/name')==rest[1].split('=')[-1]]
                for p in found: print(p['metadata']['name'])
                return
            return output(found[0] if key=='pod' else dict(items=found))
    fallback()
    if op=='patch' and rest[0]=='target':
        write('db',[p for p in read('db') if p['metadata']['uid']!=uid('pod')])


def tests():
    sys.path.insert(0,str(HERE.parent))
    from test_render import sample,IMAGES,NODES,r
    run='trg32-pilot-c-02'
    c,sec=r.settings(run,NODES,'C','quarantine',IMAGES,'intra')
    _,i,_=sample(placement='intra')
    i['run']=run
    blocks={**r.opening(c,sec),**r.application(c,i)}
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)
        for key in ('bash','jq','cat','tr','mktemp','tar','base64','cp','sha256sum'):
            (folder/key).symlink_to(shutil.which(key))
        (folder/'sleep').symlink_to('/bin/true')
        path=folder/'kubectl'
        path.write_text("#!/bin/sh\nexec "+sys.executable+" -I -B '"+str(Path(__file__).resolve())+"' \"$@\"\n")
        path.chmod(0o700)
        write(folder/'settings.json',c)
        write(folder/'inventory.json',i)
        archive='1'*64
        write(folder/'transport.json',dict(run=run,scope='private-capture-transport-only',capture_sha256=archive,fragments=[1]))
        write(folder/'retry.json',dict(scope=run,attempt='trg32-pilot-c-04',retry_of='trg32-pilot-c-03',agent=c['images']['agent']))
        for file,state in [('status','activated'),('driver','issued')]:
            write(folder/(file+'.json'),dict(run=run,stage=state,exit=0))
        write(folder/'guard.json',dict(uid=uid('guard'),rv='100'))
        (folder/'agent-created.jsonl').write_text(''.join(json.dumps(dict(name=run+'-'+k,uid=uid(k),target_uid=uid('pod')))+'\n' for k in ('agent','retire')))
        db=[dict(kind='Pod',metadata=dict(uid=uid('pod'),name='target-abc',namespace='trg31-protected',resourceVersion='100'))]
        ids={'Namespace':{'trg31-protected':'namespace_uid','trg31-system':'system_uid','trg31-controls':'controls_uid'},
             'ConfigMap':{run:'journal_uid'},'Deployment':{'target':'workload_uid'},'ArtifactTrustAssessment':{'assessment':'assessment_uid'}}
        for b in ('00-scope','10-access','15-journal','16-maintenance','20-services','30-guard','40-challenge','50-control','60-witness','agent-template'):
            for o in blocks[b]['items']:
                m=o['metadata']
                ident=i.get(ids.get(o['kind'],{}).get(m['name']),uid(o['kind']+m.get('namespace','')+m['name']))
                m.update(uid=ident,resourceVersion='100')
                if o['kind']=='ValidatingWebhookConfiguration':m['uid']=uid('guard')
                if o['kind']=='Deployment':o['spec']['replicas']=1
                if o['kind']=='Pod':
                    m['uid']=uid(m['name'].split('-')[-1])
                    o['spec']['nodeName']=NODES[0]
                    for item in o['spec']['containers'][0]['env']:
                        if item['name']=='TRG32_TARGET_POD_UID':item['value']=uid('pod')
                    o['status']=dict(containerStatuses=[dict(state={'running':{}},imageID=c['images']['agent'],restartCount=0)])
                db.append(o)
        write(folder/'db',db)
        env=dict(PATH=tmp,TMPDIR=tmp,ISOLATED_CLI='1',KUBE_SYSTEM_UID=i['cluster_uid'],COPY_A_SHA256=archive,COPY_B_SHA256=archive)
        if 'LD_LIBRARY_PATH' in os.environ:env['LD_LIBRARY_PATH']=os.environ['LD_LIBRARY_PATH']
        def call(file,*args,ok=True):
            p=subprocess.run([shutil.which('bash'),str(HERE/file),*args],cwd=tmp,capture_output=True,env=env,timeout=60)
            assert (p.returncode==0)==ok,(file,p.returncode,p.stderr[-800:])
            return p.stdout
        out=call('close-snapshot.sh')
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode(out)),mode='r:') as t:
            for item in t:
                if not item.isfile():continue
                nm=item.name.removeprefix('./')
                assert nm==Path(nm).name
                (folder/nm).write_bytes(t.extractfile(item).read())
        shutil.copy(HERE.parent/'retire.sh',folder)
        digest=hashlib.sha256((folder/'SHA256SUMS').read_bytes()).hexdigest()
        env.update(SNAP_A_SHA256=digest,SNAP_B_SHA256='f'*64)
        call('close.sh','quiesce',ok=False)
        env['SNAP_B_SHA256']=digest
        receipt=call('close.sh','quiesce')
        assert (folder/'retirement-checked').is_file()
        assert json.loads(receipt)['retire_exit']==0
        (folder/'retire.json').write_bytes(receipt)
        env.update(RETIRE_A_SHA256=hashlib.sha256(receipt).hexdigest(),RETIRE_B_SHA256='0'*64)
        call('close.sh','access',ok=False)
        env['RETIRE_B_SHA256']=env['RETIRE_A_SHA256']
        call('close.sh','access')
        end=read(folder/'db')
        assert all(o['kind'] not in ('RoleBinding','Role','ClusterRole','ClusterRoleBinding','ValidatingWebhookConfiguration','Pod') for o in end)
        assert len([o for o in end if o['kind']=='Namespace'])==3
        assert all(o['spec']['replicas']==0 for o in end if o['kind']=='Deployment')
        print('offline closure, missing backup, link-retirement call and UID guards OK')


if __name__=='__main__':
    if os.getenv('ISOLATED_CLI'):transport()
    else:tests()

