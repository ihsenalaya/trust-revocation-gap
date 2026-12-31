"""Private, offline projections for an independent same-host pilot on the other AKS worker."""
import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import render as r
need=r.need
OLD='trg32-pilot-c-02'
RUN='trg32-pilot-c-09'
TARGET='target-b'
ATA='assessment-b'
TAG='trg31.io/target'
PLAN='trg31-probes-b'
NAMES={'target':TARGET, 'assessment':ATA, 'trg31-probes':PLAN, 'trg31-anchor':'trg31-anchor-b',
       'trg31-decision':'trg31-decision-b', 'trustgap-quarantine-target':'trustgap-quarantine-target-b',
       'trg31-deny-target':'trg31-deny-target-b'}
ACCESS={'Role','RoleBinding','ClusterRole','ClusterRoleBinding'}
IDS={'assessment_uid','workload_uid','journal_uid'}
PEERS={'client','witness','observer','source','controller','webhook'}
PINS={'inventory':'f3a4ae3f9ca6617335fbc05741dcf86fd94f8bff59aac55dc36749d29775adca',
      'settings':'f98243885a17e5edee73bac66e10b6b52e583b9e0faad3d0e6bdc7b63739e81c',
      'basis':'507d3b92592b89804934ed4b32b8df98a7c24d28e4dcf381392d57fa3eb19b6b',
      '10-rights':'8495b09749ef56210eb1b41788e338f9b589a2862ea0cca88b86ae52df334c36'}


def checked_specs(directory):
    p=directory.parent/'trg32-pilot-c-07-run'/'recover'/'snapshot07.json'
    need(not p.is_symlink() and r.sha(p.read_bytes())=='73b1b0a87beb8ebee0e347282a8380f41f890cced469c60305f51b7ecb0c639c',
         'prior spec reference')
    return r.read(p)


def spec_hash(spec):
    s=deepcopy(spec)
    s['replicas']=0
    s['template']['spec']['nodeSelector'][r.HOST]=''
    return r.sha((json.dumps(s,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)+'\n').encode())


def baseline(d):
    directory=d
    def checked(k):
        p=d/(k+'.json')
        need(not p.is_symlink() and r.sha(p.read_bytes())==PINS[k],'reference drift')
        return r.read(p)
    c,i,b,a=map(checked,('settings','inventory','basis','10-rights'))
    need(c['run']==i['run']==OLD and c['nodes']==i['nodes'] and c['backend']=='C'
         and c['placement']=='intra' and c['action']=='quarantine','prior scope')
    d={x['name']:x for x in b['deployments']}
    need(len(b['deployments'])==7 and set(d)==PEERS|{'target'} and d['target']['uid']==i['workload_uid'],
         'reference deployments')
    r.application(c,i)
    # Original Deployment specs, normalized before the C07 restoration.
    snap = checked_specs(directory)
    for x in snap['deployments']:
        need(d[x['name']]['uid']==x['uid'] and d[x['name']]['ns']==x['ns'],'snapshot identity')
        d[x['name']]['spec_hash']=x['spec']
    return c,i,d,a


IMAGE_PINS={'agent':'e62eb68ee6c9c48a591dc5ee9e98b914cb938b5f0dbe84f9ce3990bece449ede',
            'control':'b7da6d4a8e8e1fab20359d2e8a735347c96c972008d22b901a55d6498bd25e8b',
            'observer':'6c5cf61661d6cac038feab8657a89c8fecd8ba3499af0bc77d276b3512ae37d0'}


def settings(c,images):
    need(set(images)=={'control','agent','observer'},'three fresh image pins')
    prefix=c['images']['probe'].split('/')[0]+'/trg/'
    old={x.split('@')[-1] for x in c['images'].values()}
    new={x.split('@')[-1] for x in images.values()}
    need(len(new)==3 and not new & old,'image reuse')
    for key,image in images.items():
        need(image==prefix+'second-'+key+'@sha256:'+IMAGE_PINS[key],'unexpected image')
    im=dict(c['images'],controller=images['control'],webhook=images['control'],
            agent=images['agent'],observer=images['observer'])
    return dict(c,run=RUN,nodes=c['nodes'][::-1],images=im)


def swap_names(spec):
    for vol in spec.get('volumes',[]):
        if vol['name']=='plan':
            cm=vol['configMap']
            need(cm['name']=='trg31-probes','probe mount')
            cm['name']=PLAN
    for ctr in spec['containers']:
        for e in ctr.get('env',[]):
            if e['name'] in ('TRG31_WORKLOAD','TRG31_ASSESSMENT'):
                need(e['value']=={'TRG31_WORKLOAD':'target','TRG31_ASSESSMENT':'assessment'}[e['name']],'binding')
                e['value']=NAMES[e['value']]


def opening(c,access):
    """No change to an existing namespace, source, RBAC grant, policy or anchor."""
    o=r.opening(c,[])
    new=[x for k in ('10-access','15-journal') for x in o[k]['items']
         if x['kind']=='ConfigMap' and x['metadata']['name'] in ('trg31-probes',RUN)]
    need(len(new)==4,'expected three plans and one journal')
    for cm in new:
        if cm['metadata']['name']=='trg31-probes':
            cm['metadata']['name']=PLAN
    dep,ata=o['40-challenge']['items']
    need(dep['metadata']['name']=='target' and dep['spec']['replicas']==0 and
         ata['metadata']['name']=='assessment' and ata['spec']['workload']['name']=='target','challenge')
    dep['metadata']['name']=TARGET
    ata['metadata']['name']=ATA
    ata['spec']['workload']['name']=TARGET
    labels=dep['spec']['selector']['matchLabels']
    need(labels[TAG]=='target' and labels==dep['spec']['template']['metadata']['labels'],'selector')
    dep['spec']['selector']['matchLabels']=dict(labels,**{TAG:TARGET})
    dep['spec']['template']['metadata']['labels']=dict(labels,**{TAG:TARGET})
    swap_names(dep['spec']['template']['spec'])
    # Restore exactly the previous role names, subjects, resources and verbs.
    # Only the object names on read/write permissions follow the new workload.
    gr=deepcopy(access)
    for x in gr['items']:
        need(x['kind'] in ACCESS and x['metadata']['labels'][r.OWNER]==OLD,'RBAC shape')
        x['metadata']['labels'][r.OWNER]=RUN
        for rule in x.get('rules',[]):
            if 'resourceNames' in rule:
                rule['resourceNames']=[RUN if n==OLD else NAMES.get(n,n) for n in rule['resourceNames']]
    # Existing cluster role name deliberately unchanged, namespace/get only.
    return {'create-only':r.batch(new+[dep,ata],RUN),'10-rights':gr}


def subset(expected,observed):
    if isinstance(expected,dict):
        return isinstance(observed,dict) and all(k in observed and subset(v,observed[k]) for k,v in expected.items())
    if isinstance(expected,list):
        return isinstance(observed,list) and len(observed)==len(expected) and all(subset(x,y) for x,y in zip(expected,observed))
    return type(expected) is type(observed) and expected==observed


def key(x):
    return x['kind'],x['metadata']['namespace'],x['metadata']['name']


def bind(i,c,create,receipt,reference):
    need(receipt['kind']=='List' and len(receipt['items'])==6,'creation receipts')
    objects={key(x):x for x in receipt['items']}
    uid=set()
    ids={}
    old={v for v in i.values() if isinstance(v,str)}|set(i['boots']+i['node_uids'])
    for expected in create['items']:
        x=objects[key(expected)]
        m=x['metadata']
        u=m['uid']
        need(re.fullmatch(r.UID,u) and u not in old|uid and m.get('resourceVersion') and
             not m.get('ownerReferences') and not m.get('deletionTimestamp') and
             subset(expected,x),'fresh object identity')
        uid.add(u)
        if x['kind']=='ConfigMap':
            need(x['data']==expected['data'] and not x.get('binaryData') and not x.get('immutable'),'preseeded ConfigMap')
            if m['name']==RUN:
                ids['journal_uid']=u
        elif x['kind']=='Deployment':
            t=x['spec']['template']
            need(m['generation']==1 and x.get('status',{}).get('replicas',0)==0 and
                 x['spec']['selector']==expected['spec']['selector'] and t['metadata']['labels']==expected['spec']['template']['metadata']['labels'] and
                 t['spec']['nodeSelector']==expected['spec']['template']['spec']['nodeSelector'],'target mutation')
            # Reverse only the intentional projection on an in-memory copy.
            s=deepcopy(x['spec'])
            s['selector']['matchLabels'][TAG]='target'
            s['template']['metadata']['labels'][TAG]='target'
            for v in s['template']['spec']['volumes']:
                if v['name']=='plan':
                    v['configMap']['name']='trg31-probes'
                elif v['name']=='gate':
                    v['hostPath']['path']='/run/'+OLD
            need(spec_hash(s)==reference['target']['spec_hash'],'target normalized spec differs from C07')
            ids['workload_uid']=u
        else:
            need(m['generation']==1 and not x.get('status') and x['spec']==expected['spec'],'ATA not pristine')
            ids['assessment_uid']=u
    need(set(ids)==IDS,'missing identity')
    inv=dict(i,run=RUN,**ids)
    for name in ('nodes','node_uids','boots'):
        inv[name]=i[name][::-1]
    r.application(c,inv)
    return inv


def app(c,inv):
    docs=json.loads(json.dumps(r.application(c,inv)))
    peers={}
    for k in ('20-services','50-control','60-witness'):
        for d in docs[k]['items']:
            if d['kind']=='Deployment':
                name=d['metadata']['name']
                swap_names(d['spec']['template']['spec'])
                peers[name]=d
    need(set(peers)==PEERS,'expected technical Deployments')
    for pod in docs['agent-template']['items']:
        spec=pod['spec']
        swap_names(spec)
        p,=[v for v in spec['containers'][0]['volumeMounts'] if v['name']=='pins']
        need(p=={'name':'pins','mountPath':'/sys/fs/bpf','readOnly':False},'pin layout')
        p['mountPath']='/trg32-pins'
    return peers, {k:docs[k] for k in ('agent-template','30-guard')}


def plan():
    b=(r.BASE/'verifier/plan.py').read_bytes().replace(b'\r\n',b'\n')
    need(r.sha(b)=='52d894ba5c19430f734f7e3556edcfaae2d2400392b6eb0e5e9b61bb67b0dd21','plan drift')
    return b.replace(b"'trg31-probes'",b"'trg31-probes-b'").replace(
        b"['trg31.io/target']=='target'",b"['trg31.io/target']=='target-b'")


def old_peers(c,i):
    docs=r.application(c,i)
    return {d['metadata']['name']:d for k in ('20-services','50-control','60-witness')
            for d in docs[k]['items'] if d['kind']=='Deployment'}


def diff(a,b,path=''):
    need(type(a) is type(b),'model type')
    if isinstance(a,dict):
        need(set(a)==set(b),'model keys')
        for k in a:
            yield from diff(a[k],b[k],path+'/'+k.replace('~','~0').replace('/','~1'))
    elif isinstance(a,list):
        need(len(a)==len(b),'model length')
        for idx,(left,right) in enumerate(zip(a,b)):
            yield from diff(left,right,path+'/'+str(idx))
    elif a!=b:
        need(re.fullmatch('/spec/template/spec/(nodeSelector/kubernetes.io~1hostname|containers/0/(env/[0-9]+/value|image)|volumes/[0-9]+/configMap/name)',path),
             'unexpected technical change')
        yield path,a,b


def patches(old,new,deployments,live,restore=False):
    """Only modelled scalar differences. Exact observed spec and RV are CAS preconditions."""
    need(live['kind']=='List' and len(live['items'])==6,'expected six idle Deployments')
    curr={v['metadata']['name']:v for v in live['items']}
    need(set(curr)==set(old)==set(new)==PEERS,'technical inventory')
    result={}
    for name in sorted(PEERS):
        current=curr[name]
        ref=deployments[name]
        md=current['metadata']
        state=current.get('status',{})
        need(current['kind']=='Deployment' and current['apiVersion']=='apps/v1' and
             md['uid']==ref['uid'] and md['namespace']==ref['ns'] and md['resourceVersion'] and
             md['labels'][r.OWNER]==OLD and not md.get('deletionTimestamp') and not md.get('ownerReferences') and
             state.get('observedGeneration')==md['generation'] and
             all(state.get(k,0)==0 for k in ('replicas','availableReplicas','readyReplicas','updatedReplicas','terminatingReplicas')),
             'technical Deployment busy or foreign')
        model=dict(old[name]['spec'],replicas=0)
        if name=='source':
            # API omits the false boolean for a writable VolumeMount.
            desired=model['template']['spec']['containers'][0]['volumeMounts'][0]
            actual=current['spec']['template']['spec']['containers'][0]['volumeMounts'][0]
            if 'readOnly' not in actual:
                model=deepcopy(model)
                need(desired['name']=='state' and desired['readOnly'] is False,'source state')
                del model['template']['spec']['containers'][0]['volumeMounts'][0]['readOnly']
        need(subset(model,current['spec']) and current['spec']['selector']==model['selector'] and
             current['spec']['template']['spec']['nodeSelector']==model['template']['spec']['nodeSelector'],
             'unexpected technical spec')
        tests=[dict(op='test',path='/metadata/'+k,value=md[k]) for k in ('uid','resourceVersion')]
        tests.append(dict(op='test',path='/spec',value=current['spec']))
        changes=list(diff(old[name]['spec'],new[name]['spec'],'/spec'))
        need(changes,'missing node transfer')
        normalized=deepcopy(current['spec'])
        if restore:
            for path,initial,previous in changes:
                parts=path.split('/')[2:]
                root=normalized
                for part in parts[:-1]:
                    root=root[int(part) if isinstance(root,list) else part.replace('~1','/')]
                final=parts[-1].replace('~1','/')
                need(root[final]==initial,'unexpected transition')
                root[final]=previous
        need(spec_hash(normalized)==ref['spec_hash'],'C07 normalized technical spec mismatch')
        tests.extend(dict(op='test',path=p,value=a) for p,a,b in changes)
        tests.extend(dict(op='replace',path=p,value=b) for p,a,b in changes)
        result[name]=dict(namespace=ref['ns'],name=name,patch=tests)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference',type=Path,required=True)
    parser.add_argument('--images',type=Path,required=True)
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--created',type=Path)
    parser.add_argument('--idle',type=Path)
    parser.add_argument('--restore',action='store_true')
    a=parser.parse_args()
    prior,i,ids,access=baseline(a.reference)
    c=settings(prior,r.read(a.images))
    docs=opening(c,access)
    need(not a.idle or a.created,'missing creation receipts')
    need(not a.restore or a.idle,'missing shutdown inventory')
    if a.created:
        inv=bind(i,c,docs['create-only'],r.read(a.created),ids)
        peers,docs=app(c,inv)
        docs.update(settings=c,inventory=inv)
        if a.idle:
            old=old_peers(prior,i)
            pairs=(peers,old) if a.restore else (old,peers)
            projected=patches(*pairs,ids,r.read(a.idle),a.restore)
            if a.restore:
                docs={}
            docs['restore' if a.restore else 'stage']=projected
    if not a.restore:
        script=plan()
    a.out.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,value in docs.items():
        r.write(a.out/(name+'.json'),value)
    if not a.restore:
        with (a.out/'plan.py').open('xb') as f:
            f.write(script)
    print('second worker, offline only',sorted(docs))


if __name__=='__main__':
    os.umask(0o077)
    main()
