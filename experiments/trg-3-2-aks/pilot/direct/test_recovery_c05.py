"""Synthetic C02 through C05, private program pins and signed continuity. Deliberately isolated PATH."""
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
    if op=='get' and k=='pod' and rest[0].endswith('-agent') and '--ignore-not-found' not in args:
        return output(dict(metadata=dict(uid=uid(rest[0])),status=dict(qosClass='BestEffort',containerStatuses=[dict(restartCount=0)])))
    if op=='get' and k=='validatingwebhookconfiguration' and '--ignore-not-found' not in args:
        os.environ['RESUME_GUARD_UID']=uid('guard')
        return fallback()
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
    import recovery_c05_verify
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
        (prior/'agent-created.jsonl').write_text(''.join(json.dumps(dict(name=r.RUN+'-'+x,target_uid=uid('old'),uid=uid(x+'-holder')))+'\n' for x in ('agent','retire')))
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
        import recovery_c04 as c4
        dst2=root/'trial'
        a2=root/'failure'
        shutil.copytree(prior,a2)
        shutil.copy(dst/'settings.json',a2/'settings.json')
        write(a2/'status.json',dict(run=r.RUN,stage='wait',exit=1))
        j3=read(a2/'journal.json')
        rec=json.loads(j3['data']['record']);rec['Generation']=5;rec['Version']+=1000
        j3['data']['record']=r.rawjson(rec)
        j3['data']['signature']=base64.b64encode(sk.sign(('TRG32/decision/v1\n'+r.scope(c,i)+'\n'+j3['data']['record']).encode())).decode()
        j3['metadata']['resourceVersion']='22'
        write(a2/'journal.json',j3)
        (a2/'agent-created.jsonl').write_text((a2/'agent-created.jsonl').read_text().replace(uid('old'),uid('middle')))
        (a2/'SHA256SUMS').write_text(''.join(r.sha(o.read_bytes())+'  ./'+o.name+'\n' for o in a2.glob('*.json*')))
        void=read(root/'empty.json')
        void.update(retry=r.RETRY,pod=uid('middle'),archives_sha256=hs(a2/'SHA256SUMS'))
        for point in ['first','second']:
            v=void['probe'][point]
            v['state'].update(count=1,durable_candidate=True);v['pins'].update(count=1,trg32={'secure':True,'count':0})
        write(root/'void.json',void)
        g=dict(qualifies=False,pod=uid('middle'),boot=i['boots'][0],run=r.RUN,bound={'qos':'BestEffort'},probe=dict(version='cg-readonly-v1',boot_ok=True,fs='cgroup2',ro=True,populated=True,inodes_distinct=True,starts_parent=True,target_slice=True,stage='done',parent_steps=3,depth=5))
        write(root/'cg.json',g)
        prefix=root/'p3.json'; p3=read(dst/'prefix.json')
        p3['journal'].update(rv='22',data=j3['data'])
        p3['local'][0]['data']['record']=j3['data']['record']
        p3['local'][1]['data']['generation']='5'
        write(prefix,p3)
        c4.prepare(a2,prefix,root/'void.json','test.azurecr.io/trg/test@sha256:'+'6'*64,dst2,dst,root/'cg.json')
        import recovery_c05 as c5
        a3=root/'failure04'
        shutil.copytree(a2,a3)
        shutil.copy(dst2/'settings.json',a3/'settings.json')
        rec['Generation']=6;rec['Version']+=1000
        j3['data']['record']=r.rawjson(rec)
        j3['data']['signature']=base64.b64encode(sk.sign(('TRG32/decision/v1\n'+r.scope(c,i)+'\n'+j3['data']['record']).encode())).decode()
        j3['metadata']['resourceVersion']='24'
        write(a3/'journal.json',j3)
        (a3/'agent.log').write_text('trg32-check stage=sync.acquire errno=1\n')
        (a3/'agent-created.jsonl').write_text((a3/'agent-created.jsonl').read_text().replace(uid('middle'),uid('retained')))
        (a3/'SHA256SUMS').write_text(''.join(r.sha(o.read_bytes())+'  ./'+o.name+'\n' for o in a3.iterdir() if o.name!='SHA256SUMS'))
        void.update(retry=c4.RETRY,purpose='read-only-inventory-after-sync-failure',pod=uid('retained'),archives_sha256=hs(a3/'SHA256SUMS'))
        void['probe'].update(version='trg32-readonly-inventory-v1',retained_inventory_verified=True,empty_verified=False)
        for point in ['first','second']:
            v=void['probe'][point]
            v['pins']['trg32'].update(count=1,pod_uid=uid('retained'),pod=dict(secure=True,count=4,entries=['trg31_counts','trg31_egress','trg31_ingress','trg31_lease'],inventory_sha256='e'*64))
        void.update(retry_sha256=hs(dst2/'retry.json'),hold=dict(uid=uid('retire-holder'),read_only_cgroup_spec=True,host_path_bound_to_target=True))
        void['probe'].update(programs_verified=False,pins_removed=False,cgroup_removed='unknown',links_detached='unknown')
        write(root/'retained.json',void)
        p3['journal'].update(rv='24',data=j3['data'])
        p3['local'][0]['data']['record']=j3['data']['record']
        p3['local'][1]['data']['generation']='6'
        prefix=root/'p4.json'
        write(prefix,p3)
        bad=read(root/'retained.json')
        bad['probe']['first']['pins']['trg32']['count']=2
        try:c5.checked_prefix(a3,p3,bad,dst2)
        except ValueError:pass
        else: raise AssertionError('unexpected retained pin accepted')
        dst=root/'new05'
        c5.prepare(a3,prefix,root/'retained.json','test.azurecr.io/trg/test@sha256:'+'7'*64,dst,dst2)
        for shell in ('close.sh','close-snapshot.sh'):
            subprocess.run(['bash','-n',str(dst/shell)],check=True)
            assert 'trg32-pilot-c-05' in (dst/shell).read_text()
        inject(dst)
        write(dst/'journal-live',j3)
        local=read(dst/'local-live')
        local[0]['data']['record']=j3['data']['record']
        local[1]['data']['generation']='6'
        write(dst/'local-live',local)
        env.update(PREFIX_A_SHA256=hs(prefix),PREFIX_B_SHA256=hs(prefix))
        check=subprocess.run([shutil.which("bash"),'start.sh'],cwd=dst,env=env,capture_output=True,timeout=100)
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode(check.stdout)),mode='r:') as t:
            status=json.load(t.extractfile('./status.json'))
            assert check.returncode==0 and status['stage']=='activated',(status,check.stderr[-600:])
            retry=json.load(t.extractfile('./retry.json'))
            assert retry['attempt']==c5.RETRY and retry['retry_of']==c4.RETRY
        print('Synthetic signed restart, tampered proof, dry run and workload binding OK')


if __name__=='__main__':
    if os.getenv('ISOLATED_CLI'):transport()
    else:tests()
