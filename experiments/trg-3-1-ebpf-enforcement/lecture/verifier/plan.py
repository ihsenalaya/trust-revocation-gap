"""Génération locale de manifests. Aucune lecture d'API ni création d'objet Kubernetes."""
import os
import re
import sys
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from evidence import NS,ROLES,need,parse,plan_ok,sha,text_bytes

NS_BY_ROLE={'target':'trg31-protected','client':'trg31-controls','witness':'trg31-controls','observer':'trg31-system'}
SPEC={'run','start_ns','duration_s','generation','assessment_uid','workload_uid','image','backend'}

def pod(role,obj):
    meta,spec,status=obj['metadata'],obj['spec'],obj['status']
    observer=role=='observer'
    name=meta['name']
    need(obj['kind']=='Pod'and obj['apiVersion']=='v1'and meta['namespace']==NS_BY_ROLE[role]and
         name.startswith(role+'-')and meta['uid']and meta['resourceVersion']and not meta.get('deletionTimestamp'),'pod_identity')
    refs=[r for r in meta['ownerReferences']if r.get('controller')is True]
    need(len(refs)==1 and refs[0]['kind']=='ReplicaSet'and refs[0]['apiVersion']=='apps/v1'and
         refs[0]['uid']and refs[0]['name'].startswith(role+'-')and name.startswith(refs[0]['name']+'-'),'owner')
    need(spec['serviceAccountName']==('observer'if observer else'trg31-app')and
         not spec.get('hostNetwork')and not spec.get('hostPID')and not spec.get('hostIPC')and not spec.get('ephemeralContainers'),'pod_scope')
    if not observer:
        need(spec['automountServiceAccountToken']is False,'token')
    else:
        need(spec.get('automountServiceAccountToken')is not False,'observer_token')
    containers=spec['containers']
    ctr,=containers
    cname='observer'if observer else'app'
    state,=status['containerStatuses']
    need(status['phase']=='Running'and state['name']==cname==ctr['name']and state['ready']is True and
         'running'in state['state']and state['restartCount']==0 and re.fullmatch('containerd://[a-f0-9]{64}',state['containerID']),'container')
    need(re.fullmatch(r'[-A-Za-z0-9._/:]+@sha256:[0-9a-f]{64}',ctr['image'])and
         state['imageID'].split('@')[-1]==ctr['image'].split('@')[-1],'digest')
    script='/opt/trg31/'+('observer.py'if observer else'probe.py')
    need(ctr.get('command',[])+ctr.get('args',[])in ([],['python3','-I','-B',script],['/usr/bin/python3','-I','-B','-S',script]),'command')
    vol,=[v for v in spec['volumes']if v['name']=='plan']
    item,=[m for m in ctr['volumeMounts']if m['mountPath']=='/plan']
    need(vol['configMap']['name']=='trg31-probes'and item['name']=='plan'and item['readOnly']is True and
         not item.get('subPath')and not item.get('subPathExpr'),'plan_mount')
    cm=vol['configMap']
    if 'items'in cm:
        need(any(v['key']=='plan.json'and v['path']=='plan.json'for v in cm['items']),'projected_key')
    env={e['name']:e for e in ctr['env']}
    need(len(env)==len(ctr['env'])and not ctr.get('envFrom')and env['TRG31_NAMESPACE']['value']=='trg31-protected'and
         env['TRG31_HOLD']['value']=='1'and env.get('TRG31_PLAN_FILE',{'value':'/plan/plan.json'})['value']=='/plan/plan.json','env')
    if not observer:
        need(env['TRG31_ROLE']['value']==role,'role')
        for k,field in (('POD_UID','metadata.uid'),('POD_IP','status.podIP'),('NODE_NAME','spec.nodeName')):
            need(env[k]['valueFrom']['fieldRef']['fieldPath']==field,'downward_api')
    need(meta['labels']['app.kubernetes.io/name']==role,'role_label')
    if role=='target':
        need(meta['labels']['trg31.io/target']=='target','scope')
    if not observer:
        need(spec['nodeSelector']['kubernetes.io/hostname']==spec['nodeName'],'node')
    return dict(uid=meta['uid'],name=name,ip=status['podIP'],node=spec['nodeName'])

def generate(spec,objects,now):
    need(set(spec)==SPEC and set(objects)==set(NS_BY_ROLE),'inputs')
    peers={k:pod(k,o)for k,o in objects.items()}
    need(all(len({v[k]for v in peers.values()})==4 for k in ('uid','ip','name')),'duplicate_pod')
    need(len({o['status']['containerStatuses'][0]['containerID']for o in objects.values()})==4,'duplicate_container')
    peers.pop('observer')
    p=plan_ok(dict(spec,namespace='trg31-protected',peers=peers))
    need(8<=p['duration_s']<=600 and 10*NS<=p['start_ns']-now<=240*NS,'schedule')
    need(all(objects[role]['spec']['containers'][0]['image']==p['image']for role in ROLES),'peer_image')
    raw=text_bytes(p).decode()
    manifests={ns:dict(kind='ConfigMap',apiVersion='v1',metadata=dict(namespace=ns,name='trg31-probes'),
                       data={'plan.json':raw}) for ns in sorted(set(NS_BY_ROLE.values()))}
    return p,manifests

def main(src,out):
    def load(name):
        f=src/(name+'.json')
        need(f.is_file()and not f.is_symlink()and f.stat().st_size<=1024**2,'file')
        return parse(f.read_bytes())
    p,m=generate(load('spec'),{k:load(k)for k in NS_BY_ROLE},time.time_ns())
    out.mkdir()
    with (out/'plan.json').open('xb')as fp:
        fp.write(text_bytes(p))
    for ns,doc in m.items():
        with (out/(ns+'.json')).open('xb')as fp:
            fp.write(text_bytes(doc)+b'\n')
    print(sha(text_bytes(p)))

if __name__=='__main__':
    try:main(*map(Path,sys.argv[1:]))
    except Exception as exc:
        print(type(exc).__name__,file=sys.stderr)
        sys.exit(3)

