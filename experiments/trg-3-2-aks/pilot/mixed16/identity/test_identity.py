"""In-memory checks against pinned C11/C13/C14/C15 inputs. No private material is emitted."""
import os,sys,json
from pathlib import Path
from copy import deepcopy
sys.path.insert(0,str(Path(__file__).resolve().parent))
import identity as z
from identity import need


def fixture(work,n):
    c,i,ids,acl,b,keys=z.basis(work,16)
    b['scope']=z.tag(n)
    images={k:c['images']['probe'].split('/')[0]+'/trg/idle32-'+k+'@sha256:'+z.sha(k.encode()) for k in ['control','agent','observer']}
    cfg,sec=z.config(n,c,images,keys)
    create,rights=z.opening(n,cfg,acl)
    need([v['metadata']['name'] for v in sec['items']]==[z.names(n)[k] for k in z.SEC],'key names')
    need(len(create['items'])==7 and len(sec['items'])==3,'new objects')
    rows=deepcopy(create)
    for k,item in enumerate(rows['items'],1):
        item['metadata'].update(uid=f'00000000-0000-4000-8000-{k:012d}',resourceVersion=str(k),generation=1)
    target=rows['items'][-2]['spec']
    parent=z.read(z.folder(work,11 if n==16 else 13)/'prefix.json')['deployed']
    name='target' if n==16 else 'target-b'
    target.update(revisionHistoryLimit=10,progressDeadlineSeconds=600)
    t=deepcopy(parent[name]['spec']['template'])
    t['metadata']['labels'][z.TAG]=z.names(n)['target']
    s=t['spec']
    s['containers'][0]['image']=cfg['images']['probe']
    s['volumes'][0]['configMap']['name']=z.names(n)[z.PLAN]
    s['volumes'][1]['hostPath']['path']='/run/'+z.tag(n)
    z.attach_permit(s,'target',n,cfg)
    target['template']=t
    idle=[]
    for row in b['deployments']:
        if row['name'] not in z.PEERS: continue
        meta=dict(name=row['name'],namespace=row['ns'],uid=row['uid'],resourceVersion='10',generation=1,
                  labels={z.r.OWNER:row['owner']})
        idle.append(dict(apiVersion='apps/v1',kind='Deployment',metadata=meta,spec=deepcopy(row['spec']),
                         status=dict(observedGeneration=1)))
    return (n,c,i,b,acl,cfg,rows,dict(kind='List',items=idle))


def rejected(fn):
    try:fn()
    except ValueError:return
    raise AssertionError('mutant accepted')


def exercise(work,n):
    args=fixture(work,n)
    out=z.generate(*args)
    assert '05-private.json' not in out
    assert len(json.loads(out['stage.json']))==6
    pre=json.loads(out['prefix.json'])
    for k,item in pre['deployed'].items():
        assert item['spec']['replicas']==0
        assert item['spec']['template']['spec']['nodeSelector'][z.r.HOST]==pre['inventory']['nodes'][0]
        spec=item['spec']['template']['spec']
        co=spec['containers'][0]
        if k=='client' or k.startswith('target-'):
            assert spec['volumes'][-1]==dict(name='auth',hostPath=dict(path='/run/'+z.tag(n)+'-auth',type='DirectoryOrCreate'))
            assert co['volumeMounts'][-1]==dict(name='auth',mountPath='/app-auth',readOnly=True)
        else:
            assert all(x['name']!='auth' for x in spec.get('volumes',[]))
        assert [x['value'] for x in co.get('env',[]) if x['name']=='TRG32_AGENT_PUBLIC']==([pre['settings']['agent_public']] if k in ('webhook','client') or k.startswith('target-') else [])
    assert pre['ata']['artifactRef'].endswith(z.PROBE)
    assert pre['settings']['signer_public']==pre['evidence']['data']['trustedPublicKeyB64']
    for pod in json.loads(out['agent-template.json'])['items']:
        mounts={v['name']:v['hostPath']['path'] for v in pod['spec']['volumes'] if 'hostPath' in v}
        assert mounts['pins']=='/sys/fs/bpf/'+z.tag(n) and mounts['gate']=='/run/'+z.tag(n)
        assert [x['value'] for x in pod['spec']['containers'][0]['env'] if x['name']=='TRG32_JOURNAL_NAME']==[z.tag(n)]
        assert mounts['auth']=='/run/'+z.tag(n)+'-auth'
        assert pod['spec']['containers'][0]['volumeMounts'][-1]==dict(name='auth',mountPath='/app-auth')
        if pod['spec']['serviceAccountName']=='agent':assert mounts['proofs']=='/var/lib/trg32/'+z.tag(n)
    for j,mutate in enumerate([
        lambda a:a[-2]['items'][0]['metadata'].update(uid=a[2]['workload_uid']),
        lambda a:a[-2]['items'][-1]['spec'].update(artifactRef=a[1]['images']['probe']),
        lambda a:a[-2]['items'][-2]['spec'].update(replicas=1),
        lambda a:a[-2]['items'][-2]['spec']['template']['spec'].update(hostNetwork=True),
        lambda a:a[-2]['items'][3]['data'].update(trustedPublicKeyB64=a[1]['signer_public']),
        lambda a:a[-1]['items'][0]['spec'].update(replicas=1),
        lambda a:a[-1]['items'][0]['metadata'].update(uid=a[2]['journal_uid']),
        lambda a:a[-2]['items'][-2]['spec']['template']['spec']['containers'][0]['volumeMounts'][-1].update(readOnly=False),
        lambda a:a[-2]['items'][-2]['spec']['template']['spec']['containers'][0]['env'][-1].update(value=a[1]['signer_public']),
        lambda a:a[-2]['items'][-2]['spec']['template']['spec']['volumes'][-1]['hostPath'].update(path='/run/wrong'),
    ]):
        alt=deepcopy(args)
        mutate(alt)
        try:rejected(lambda:z.generate(*alt))
        except AssertionError:raise AssertionError(j) from None
    print('C%d: fresh identity and ten rejections OK'%n)


if __name__=='__main__':
    for n in (16,17):exercise(Path(sys.argv[1]),n)
