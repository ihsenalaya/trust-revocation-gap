"""Private C09 closure inputs. No cluster calls and no forced unlink."""
from pathlib import Path
import argparse
import json
import re
import sys
import types
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import launch as l
from launch import source,r,once,RUN,OLD,need,section
P=HERE.parent
D=P/'direct'
PINS={'close-snapshot.sh':'c84593c93e676a3c8954495c86e5db17c413244fd1a9d6a9c4832c6aa28c738b',
      'close.sh':'1721a0ec170c31a2b312e23b50e44f7ffb5a14f95cc21a3d7a5005d28dc77ef8',
      'retire.sh':'ce4f0c3ac10339ff0731a22e21c95df48e76b2d9c0b5397dea753b7710e070df',
      'withdraw.py':'e2188681f257ddae7f18ce3d0087b5f8fcd7a946dc3eda58d940cf5a6c3de82e',
      'close_c05.py':'d6bd677e7acf6bf8353604bed500e3bd62438308eb899a0673fb2917699c0b0a'}


def pinned(p):
    raw=source(p)
    need(r.sha(raw)==PINS[p.name],'closure pin')
    return raw.decode()


def replace_guard(s):
    s=once(l.labels(s),'[[ $run == '+OLD,'[[ $run == '+RUN)
    return once(s,'.attempt=="trg32-pilot-c-04" and .retry_of=="trg32-pilot-c-03"',
                '.attempt==$r and .revision=="renewal2-independent" and has("retry_of") and .retry_of==null')


def zero(s):
    for before,after in (
        ('.name==$n and .labels["trg32.io/pilot"]==$r)]|',
         '.name==$n and .labels["trg32.io/pilot"]==(if $kind=="Deployment" and $n!="target-b" then "'+OLD+'" else $r end))]|'),
        ('target) [[ $uid','target-b) [[ $uid'),
        ('--arg n "$name" --arg key "$role"','--arg n "$name" --arg key "$role" --slurpfile ref prefix.json'),
        ('(.metadata.ownerReferences//[]|length)==0 and .spec.selector.matchLabels["app.kubernetes.io/name"]==$n and',
         '(.metadata.ownerReferences//[]|length)==0 and .metadata.uid==$ref[0].deployed[$n].uid and (.spec|.replicas=0)==$ref[0].deployed[$n].spec and'),
        ('patch=$(jq -ce --arg uid "$uid" --arg r "$run" --arg n "$name"',
         'local owner='+OLD+'\n if [[ $name == target-b ]];then owner=$run;fi\n patch=$(jq -ce --arg uid "$uid" --arg r "$owner" --arg n "$name"'),
        ('get pods -l "app.kubernetes.io/name=$2"','get pods -l "app.kubernetes.io/name=$(if [[ $2 == target-b ]];then echo target;else echo "$2";fi)"'),
        ('global clusterrolebindings.rbac.authorization.k8s.io "$run"','global clusterrolebindings.rbac.authorization.k8s.io '+OLD),
        ('global clusterroles.rbac.authorization.k8s.io "$run"','global clusterroles.rbac.authorization.k8s.io '+OLD)):
        s=once(s,before,after)
    return s.replace('get deployment target -o','get deployment target-b -o').replace('zero trg31-protected target\n','zero trg31-protected target-b\n')


def native(k):
    if k=='retire.sh':
        return once(pinned(P/k),'get deployment target -o','get deployment target-b -o').encode()
    s=replace_guard(pinned(D/k))
    if k=='close-snapshot.sh':
        s=once(s,'select(.metadata.labels["trg32.io/pilot"]==$run or .kind=="Pod"',
               'select(.metadata.labels["trg32.io/pilot"]==$run or (.kind=="Deployment" and .metadata.labels["trg32.io/pilot"]=="'+OLD+'") or .kind=="Pod"')
        s=once(s,'assessment -o json','assessment-b -o json')
        s=once(s,' name=$run\n',' name='+OLD+'\n')
    else:
        s=once(zero(s),PINS['retire.sh'],r.sha(native('retire.sh')))
    return s.encode()


def kept(q,img,prior_count):
    need(re.fullmatch(r'[a-z0-9]{5,50}\.azurecr\.io/trg/second-agent@sha256:[0-9a-f]{64}',img)
         and prior_count in (3,4),'retained scope')
    files=q.retained(q.C07)
    for k in ('inspect.sh','access.sh'):
        s=l.labels(files[k].decode())
        s=once(s,'[[ $run == '+OLD,'[[ $run == '+RUN)
        s=section(s,' select(.scope==$r and .attempt==','[[ $prior == none ]]',
        ''' select(.scope==$r and .attempt==$r and has("retry_of") and .retry_of==null and .revision=="renewal2-independent" and
 .agent==$c[0].images.agent and .agent=="'''+img+'''" and .journal_uid==$i[0].journal_uid and .prior_pod!=$uid and
 .prior_pods[-1]==.prior_pod and (.prior_pods|index($uid))==null and
 (.prior_pods|length)=='''+str(prior_count)+''' and (.prior_pods|unique|length)=='''+str(prior_count)+''')|"none"' retry.json)''')
        # Preserve visibility of historical ReplicaSets. Require each to be empty and owned by the original target.
        s=once(s,' [.[]|select(.kind=="ReplicaSet")] as $sets |',
          ''' [.[]|select(.kind=="Deployment" and .name=="target" and .replicas==0 and .deleted==null)] as $old |
 select(($old|length)==1 and $old[0].labels["trg32.io/pilot"]=="trg32-pilot-c-02")|
 select(all(.[]|select(.kind=="ReplicaSet" and .owner[0].uid!=$i[0].workload_uid);
  .deleted==null and .replicas==0 and (.ready//0)==0 and (.owner|length)==1 and .owner[0].kind=="Deployment" and
  .owner[0].name=="target" and .owner[0].controller==true and .owner[0].uid==$old[0].uid))|
 [.[]|select(.kind=="ReplicaSet" and .owner[0].uid==$i[0].workload_uid)] as $sets |''')
        s=once(s,'.owner[0].name=="target" and .owner[0].uid==$i[0].workload_uid',
                 '.owner[0].name=="target-b" and .owner[0].uid==$i[0].workload_uid')
        s=once(s,'["trg31.io/target"]=="target"','["trg31.io/target"]=="target-b"')
        if k=='access.sh':
            s=zero(s)
        else:
            s=once(s,'get deployment target -o','get deployment target-b -o')
        s=s.replace('inventory07','inventory09').replace('C07 retained','C09 retained').replace(q.C07,RUN)
        files[k]=s.encode()
    return files


def module(path,raw):
    x=types.ModuleType('second_'+path.stem)
    x.__file__=str(path)
    exec(compile(raw,str(path),'exec'),x.__dict__)
    return x


def helper():
    path=D/'close_c05.py'
    s=pinned(path)
    s=once(s,"retry['attempt']=='trg32-pilot-c-05'","retry['attempt']==RUN")
    s=once(s,"retry['retry_of']=='trg32-pilot-c-04' and retry['prior_pins']=='retained-not-certified'",
           "retry['retry_of'] is None and retry['revision']=='renewal2-independent' and target not in retry['prior_pods']")
    c=module(path,s)
    parts=l.parts()
    c.identify=parts.identify
    c.records=parts.records
    c.RUN=RUN
    path=P/'pending'/'withdraw.py'
    s=pinned(path)
    s=once(s,"inputs['retire.sh']=checked(PILOT/'retire.sh',c.PIN['retire.sh']).encode()","inputs['retire.sh']=retire_script")
    s=once(s,"inputs=c.inspect(snapshot,anchors,h)","inputs=c.inspect(snapshot,anchors,h)\n        inputs['prefix.json']=read(d/'prefix.json',131072)")
    q=module(path,s)
    q.c=c
    q.retire_script=native('retire.sh')
    q.native=lambda d,k,attempt:native(k)
    def private(d,cluster,copies):
        h,anchors,target=c.private_inputs(d,d/'reassembled',cluster,copies)
        cfg,inv,req=[c.load(anchors[x+'.json']) for x in ('settings','inventory','retry')]
        p=c.read(d/'prefix.json',131072)
        body=c.load(p)
        need(r.sha(p)==req['prefix_sha256'] and body['settings']==cfg and body['inventory']==inv
             and cfg['run']==RUN==body['scope']==inv['run'] and body['deployed']['target-b']['uid']==inv['workload_uid'],
             'independent identity')
        # Operational release also requires the signed closing decision and host chain.
        # This is independent of the scientific quality verdict.
        v=module(HERE/'replay.py',source(HERE/'replay.py'))
        archive=c.read(d/'reassembled'/'capture.tgz',16*1024*1024)
        need(r.sha(archive)==h,'changed archive')
        files=c.unpack(archive)
        journal=c.load(files['journal.json'])
        x=v.signed.verify(dict(uid=journal['metadata']['uid'],rv=journal['metadata']['resourceVersion'],
                               data=journal['data']),cfg,inv)
        need(x['Generation']>0 and x['State']=='REVOKED' and x['Action']=='quarantine' and
             c.load(files['plan.json'])['run']==RUN and
             c.load(files['target.json'])['spec']['nodeName']==inv['nodes'][0],'decision or target')
        host=types.FunctionType(q.signed_session.__code__,dict(q.signed_session.__globals__,r=v.signed,RUN=RUN))
        host(files,cfg,inv,RUN,target)
        inventory=kept(q,cfg['images']['agent'],len(req['prior_pods']))
        q.retained=lambda attempt:inventory
        return RUN,h,target,anchors
    q.private=private
    return q


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--stage',choices=['snapshot','quiesce','access','inspect','kept'],required=True)
    cli.add_argument('--directory',type=Path,required=True)
    cli.add_argument('--cluster-uid',required=True)
    for k in ('copies','snap','retire','inventory'):
        cli.add_argument('--'+k,nargs=2,required=k=='copies',default=[])
    cli.add_argument('--finish',action='store_true')
    print(json.dumps(helper().prepare(cli.parse_args())))
