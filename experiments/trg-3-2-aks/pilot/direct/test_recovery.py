"""Synthetic C02 interruption and C03 recovery. Deliberately isolated PATH."""
from pathlib import Path
import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from test_direct import read,write,output,uid,cli as fallback


def transport():
    args=sys.argv[1:]
    if args[0].startswith('--request-timeout'):args=args[1:]
    ns=''
    if args[0]=='-n':ns,args=args[1],args[2:]
    op,k,*rest=args
    c,i=read('settings.json'),read('inventory.json')
    run=c['run']
    if op=='create' and '10-rights.json' in args:
        assert all(o['kind'] in {'Role','RoleBinding','ClusterRole','ClusterRoleBinding'} for o in read('10-rights.json')['items'])
        return
    if op=='patch' and k=='deployment' and rest[0]!='target':
        name=rest[0]
        patch=json.loads(rest[rest.index('-p')+1])
        assert patch[0]['value']==uid(name+'-dep') and patch[1]['value']=='5' and patch[-1]['value']==1
        Path(name+'-started').touch()
        return
    if op=='exec' and args[-1]=='trusted':
        assert Path('controller-started').exists()
        Path('phase').touch()
        return
    if op=='get' and k=='pods' and rest[0]=='-o' and not Path('phase').exists():return output({'items':[]})
    if op=='get' and not Path('phase').exists():
        if k in ('cm','configmap'):
            if rest[0]=='trg31-probes':
                return output(dict(metadata={'labels':{'trg32.io/pilot':run}},data={'plan.json':'{}'}))
            if rest[0]==run:return output(read('journal-live'))
            return output(dict(items=read('local-live')))
        if k=='deployments':
            return output(dict(items=[x for x in read('deploy-live') if x['metadata']['namespace']==ns]))
        if k=='deployment' and rest[0]!='target' and not Path(rest[0]+'-started').exists():
            return output([x for x in read('deploy-live') if x['metadata']['name']==rest[0]][0])
    if op=='get' and k.startswith('artifacttrust'):return output(read('ata-live'))
    return fallback()


def tests():
    import recovery as r
    from test_render import sample,IMAGES,NODES
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.exceptions import InvalidSignature
    c,secrets=r.render.settings(r.RUN,NODES,'C','quarantine',IMAGES,'intra')
    _,i,_=sample(placement='intra')
    i['run']=r.RUN
    _,_,signer,_=secrets
    sk=Ed25519PrivateKey.from_private_bytes(base64.b64decode(signer['data']['seed']))
    raw=r.rawjson(dict(State='TRUSTED',Generation=4,KeyPin=r.sha(r.rawjson(c['signer_public']).encode()),Version=1721922222726300217,
            Binding=dict(Backend='C',Image=c['images']['probe'],AssessmentUID=i['assessment_uid'],WorkloadUID=i['workload_uid'])))
    msg=('TRG32/decision/v1\n'+r.scope(c,i)+'\n'+raw).encode()
    journal=dict(metadata=dict(uid=i['journal_uid'],resourceVersion='20',labels={'trg32.io/pilot':r.RUN}),
                 data=dict(record=raw,signature=base64.b64encode(sk.sign(msg)).decode()))
    with tempfile.TemporaryDirectory() as folder:
        root=Path(folder)
        prior=root/'prior'
        prior.mkdir()
        dst=root/'new'
        write(prior/'settings.json',c)
        write(prior/'inventory.json',i)
        write(prior/'failure.json',dict(run=r.RUN,purpose='partial-failure-only'))
        write(prior/'journal.json',journal)
        (prior/'agent-created.jsonl').write_text(''.join(json.dumps(dict(name=r.RUN+'-'+x,target_uid=uid('old')))+'\n' for x in ('agent','retire')))
        deployments=[]
        for role in ('target','controller','source','webhook'):
            ns='trg31-protected' if role=='target' else 'trg31-system'
            key=i['workload_uid'] if role=='target' else uid(role+'-dep')
            spec=dict(replicas=0,template=dict(spec=dict(containers=[dict(image=c['images']['probe' if role=='target' else role])],
                   nodeSelector={'kubernetes.io/hostname':NODES[0]})))
            deployments.append(dict(metadata=dict(name=role,namespace=ns,labels={'trg32.io/pilot':r.RUN},uid=key,generation=4,
                                  resourceVersion='5'),spec=spec))
        for ns in ('trg31-protected','trg31-system'):
            write(prior/(ns+'.json'),[dict(name=d['metadata']['name'],uid=d['metadata']['uid'],kind='Deployment') for d in deployments if d['metadata']['namespace']==ns])
        (prior/'SHA256SUMS').write_text(''.join(r.sha(o.read_bytes())+'  ./'+o.name+'\n' for o in prior.glob('*.json*')))
        hs=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
        view={k:dict(count=0,secure=True,ro=True,fs='bpf' if k=='pins' else 'tmpfs') for k in ('state','pins','gates')}
        write(root/'empty.json',dict(run=r.RUN,pod=uid('old'),retirement='not-certified',boot=i['boots'][0],
                archives_sha256=hs(prior/'SHA256SUMS'),probe=dict(first=view,second=view,boot_verified=True,empty_verified=True)))
        for key in ('bash','jq','cat','tr','mktemp','tar','base64','cp','sha256sum'):
            (root/key).symlink_to(shutil.which(key))
        (root/'sleep').symlink_to('/bin/true')
        transport_path=root/'kubectl'
        transport_path.write_text("#!/bin/sh\nexec "+sys.executable+" -I -B '"+str(Path(__file__).resolve())+"' \"$@\"\n")
        transport_path.chmod(0o700)
        env=dict(PATH=folder,TMPDIR=folder,ISOLATED_CLI='1',KUBE_SYSTEM_UID=i['cluster_uid'])
        if 'LD_LIBRARY_PATH' in os.environ:env['LD_LIBRARY_PATH']=os.environ['LD_LIBRARY_PATH']
        def inject(folder):
            write(folder/'journal-live',journal)
            write(folder/'deploy-live',deployments)
            write(folder/'ata-live',dict(metadata=dict(uid=i['assessment_uid'],generation=1,resourceVersion='18'),
                status=dict(trustState='TRUSTED',observedGeneration=1,conditions=[dict(type='TRG31Applied',status='True')])))
            write(folder/'local-live',[dict(metadata=dict(name='trg31-'+name,uid=uid(name),resourceVersion='17'),data=data) for name,data in
                  [('anchor',dict(record=raw)),('decision',dict(generation='4',state='TRUSTED',operational='applied'))]])
            write(folder/'40-challenge.json',r.render.opening(c,[])['40-challenge'])
        inject(prior)
        check=subprocess.run([shutil.which("bash"),str(HERE/'recovery-check.sh')],cwd=prior,env=env,capture_output=True,timeout=60)
        assert not check.returncode,(check.returncode,check.stderr)
        prefix=root/'prefix.json'
        prefix.write_bytes(check.stdout)
        agent='test.azurecr.io/trg/test@sha256:'+'5'*64
        bad=read(prefix)
        bad['journal']['data']['record']+=' '
        try:
            r.checked_prefix(prior,bad,read(root/'empty.json'))
        except InvalidSignature:
            pass
        else: raise AssertionError('tamper accepted')
        r.prepare(prior,prefix,root/'empty.json',agent,dst)
        inject(dst)
        env.update(PREFIX_A_SHA256=hs(prefix),PREFIX_B_SHA256=hs(prefix))
        check=subprocess.run([shutil.which("bash"),'start.sh'],cwd=dst,env=env,capture_output=True,timeout=100)
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode(check.stdout)),mode='r:') as t:
            status=json.load(t.extractfile('./status.json'))
            assert check.returncode==0 and status['stage']=='activated',(status,check.stderr[-600:])
            retry=json.load(t.extractfile('./retry.json'))
            assert retry['attempt']==r.RETRY and retry['retry_of']==r.RUN
        print('Synthetic signed restart, tampered proof, dry run and workload binding OK')


if __name__=='__main__':
    if os.getenv('ISOLATED_CLI'):transport()
    else:tests()

