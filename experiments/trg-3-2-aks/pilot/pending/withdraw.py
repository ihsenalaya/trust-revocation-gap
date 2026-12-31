"""Assemble bounded, private withdrawal requests after archive re-verification."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile

HERE=Path(__file__).resolve().parent
PILOT=HERE.parent
sys.path.insert(0,str(HERE))
from resume import archive as c, C05,C06,C07,DIRECT,read,sha,load,save,need,PENDING,RUN,UID,signed,r
from activate import one,checked

def scoped(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def guard(s,attempt):
    before='.attempt=="trg32-pilot-c-05" and .retry_of=="trg32-pilot-c-04"'
    prior=C05 if attempt==C06 else C06
    if attempt==C07:
        s=one(s,'.prior_pins=="retained-not-certified"',
            '(.prior_pins=="retained-not-certified" or .prior_pins=="retired-new-uid")')
    return one(s,before,f'.attempt=="{attempt}" and .continuation_of=="{prior}" and has("retry_of") and .retry_of==null and .revision=="pending-once-v1" and (.agent|endswith("{PENDING}"))')

def retained(attempt):
    x=scoped(DIRECT/'inspect05'/'render.py','prior_inventory').scripts()
    hashes={'inspect.sh':'a675e10b242ff6e852d9d19dcbac256e39ced514924c3624ef44ab8c8550ae14',
            'access.sh':'d27734bc025ee67c3367ed591501d4346201d25a64332c4f1c81eb92ddca3644',
            'inspect_pins.py':'0d879be94ca25ae2a9b092fdcf1551000a3d0c07eec9c7346b2852701104eed2'}
    need({k:sha(v) for k,v in x.items()}==hashes and attempt in (C06,C07),'inventory scripts changed')
    num=attempt[-2:]
    parent_count=3 if attempt==C06 else 1
    gate_count=2 if attempt==C06 else 1
    p=x['inspect_pins.py'].decode().replace('C05 only','C'+num+' only').replace('inventory-v2','inventory-v3')
    p=one(p,"if not re.fullmatch(UID,prior) or prior==pod:raise ValueError('prior')",
        """history=[] if prior=='none' else prior.split(',')
        if len(set(history))!=len(history) or len(history)!="""+str(parent_count-1)+""" or any(not re.fullmatch(UID,v) or v==pod for v in history):
            raise ValueError('prior')""")
    p=one(p,'sorted([pod,prior])','sorted([pod]+history)')
    p=one(p,"if names!=[pod]:raise ValueError('foreign gate')",
        """prior=os.environ['PRIOR_UID']
                expected=[pod] if prior=='none' else [pod,prior.split(',')[-1]]
                if sorted(names)!=sorted(expected):raise ValueError('foreign gate')""")
    p=one(p,"gates['count']==1",f"gates['count']=={gate_count}")
    p=one(p,"folder.get('count')==2",f"folder.get('count')=={parent_count}")
    compile(p,'metadata-only','exec')
    out={'inspect_pins.py':p.encode()}
    for k in ('inspect.sh','access.sh'):
        s=guard(x[k].decode(),attempt)
        s=one(s,hashes['inspect_pins.py'],sha(out['inspect_pins.py']))
        s=s.replace('inventory05','inventory'+num).replace('inventory-v2','inventory-v3')
        s=s.replace('C05 retained','C'+num+' retained').replace('per-pod-program-pins-v1','pending-once-v1')
        s=one(s,'@sha256:a42d525a9b6c846d1726a25d53accb77c3f6406204ab881566e1270d5f7a9ab2',PENDING)
        count=2 if attempt==C06 else 3
        s=one(s,".prior_pod!=null)|.prior_pod' retry.json)",
            """.prior_pod!=null and .prior_pods[-1]==.prior_pod and (.prior_pods|index($uid))==null and
 (.prior_pods|length)=="""+str(count)+""" and (.prior_pods|unique|length)=="""+str(count)+""")|"""+
            ('.prior_pods|join(",")' if attempt==C06 else '"none"')+"' retry.json)")
        s=one(s,'[[ $prior =~ ^[0-9a-f-]{36}$ ]]',
              '[[ $prior =~ ^[0-9a-f-]{36},[0-9a-f-]{36}$ ]]' if attempt==C06 else '[[ $prior == none ]]')
        mark='retry:"' if k=='inspect.sh' else '.retry=="'
        s=one(s,mark+C05+'"',mark+attempt+'"')
        # A placement change rolls the target RS. Older zero-replica sets are
        # retained, but only one RS may own the sole captured live Pod.
        if attempt==C07:
            s=one(s,'''[.[]|select(.kind=="ReplicaSet" and .owner[0].controller==true and .owner[0].kind=="Deployment" and
 .owner[0].name=="target" and .owner[0].uid==$i[0].workload_uid)|.uid] as $owners|''',
            '''[.[]|select(.kind=="ReplicaSet")] as $sets |
 select(($sets|length)>0 and ($sets|map(.uid)|unique|length)==($sets|length) and
  all($sets[]; .deleted==null and (.owner|length)==1 and .owner[0].controller==true and .owner[0].kind=="Deployment" and
   .owner[0].name=="target" and .owner[0].uid==$i[0].workload_uid and .app[0].image==$c[0].images.probe and
   .init[0].image==$c[0].images.gate and
   ((.replicas==0 and (.ready//0)==0) or (.replicas==1 and .ready==1))))|
 [$sets[]|select(.replicas==1)|.uid] as $owners|''')
        if k=='access.sh':
            s=one(s,'.probe.first.gates.count==1',f'.probe.first.gates.count=={gate_count}')
            s=one(s,'.probe.first.pins.trg32.count==2',f'.probe.first.pins.trg32.count=={parent_count}')
        out[k]=s.encode()
    return out

def signed_session(files,cfg,inv,attempt,target):
    """Host receipt stream is keyed by attempt, unlike the journal and K8s names."""
    audit=scoped(PILOT.parent/'audit'/'receipts.py','pending_receipts')
    signer=audit.b64(cfg['agent_public'])
    need(len({cfg[k] for k in ('agent_public','signer_public','decision_public')})==3,'reused public key')
    pub=audit.Ed25519PublicKey.from_public_bytes(signer)
    prev=audit.ZERO
    pod=load(files['agent.json'])
    rows=[load(x)for x in files['agent-created.jsonl'].splitlines()]
    agent=pod['spec']['containers'][0]
    need(pod['metadata']['uid']==rows[0]['uid'] and rows[0]['name']==pod['metadata']['name']==RUN+'-agent'
         and [x['target_uid']for x in rows]==[target,target] and agent['image']==cfg['images']['agent'] and
         [x['value']for x in agent['env']if x['name']=='TRG32_RUN']==[attempt] and
         [x['value']for x in agent['env']if x['name']=='TRG32_TARGET_POD_UID']==[target],
         'agent Pod does not match signed-stream identity')
    payload=files['agent.jsonl']
    need(payload.endswith(b'\n'),'empty or partial agent log')
    session=None
    for pos,line in enumerate(payload.splitlines(),1):
        wrap=audit.unpack(line)
        need(set(wrap)=={'key_id','schema','payload','signature'} and wrap['key_id']==sha(signer)
             and wrap['schema']==audit.SCHEMA,'agent envelope')
        body=audit.b64(wrap['payload'])
        pub.verify(audit.b64(wrap['signature']),body)
        x=audit.unpack(body)
        if pos==1: session=x['session']
        need(x['schema']==audit.SCHEMA and x['key_id']==wrap['key_id'] and x['seq']==pos==x['index']
             and x['prev_sha256']==prev and x['scope_sha256']==r.scope(cfg,inv)
             and x['session']==session and session and x['run']==attempt and x['backend']=='C'
             and x['node']==inv['nodes'][0] and x['boot_id']==inv['boots'][0] and x['pod_uid']==target,
             'agent chain or attempt')
        prev=sha(line)

def private(d,cluster,copies):
    ra=d/'reassembled'
    retry=load(read(d/'retry.json',65536))
    attempt=retry['attempt']
    need(attempt in (C06,C07) and retry['scope']==RUN and
         retry['continuation_of']==(C05 if attempt==C06 else C06) and retry['retry_of'] is None
         and retry['revision']=='pending-once-v1' and retry['agent'].endswith(PENDING),'attempt')
    raw=read(ra/'capture.tgz',16*1024*1024)
    h=c.checked_digest(raw,copies)
    files=c.unpack(raw)
    c.identify(files)
    inv=load(files['inventory.json'])
    cfg=load(files['settings.json'])
    target=load(files['target.json'])['metadata']['uid']
    need(all(files[k]==read(d/k,65536) for k in ('settings.json','inventory.json')) and
         re.fullmatch(UID,cluster) and inv['cluster_uid']==cluster and
         cfg['images']['agent']==retry['agent'] and retry['journal_uid']==inv['journal_uid'] and
         load(files['plan.json'])['run']==attempt and target not in retry['prior_pods'] and
         load(files['target.json'])['spec']['nodeName']==inv['nodes'][0],'attempt identities')
    j=load(files['journal.json'])
    rec=signed(dict(uid=j['metadata']['uid'],rv=j['metadata']['resourceVersion'],data=j['data']),cfg,inv)
    need(rec['Generation']>retry['prior_generation'] and rec['State']=='REVOKED','no signed final withdrawal')
    signed_session(files,cfg,inv,attempt,target)
    tr=scoped(PILOT/'transport_pending.py','transport_pending')
    reader=tr.make(int(attempt[-2:]))[2]
    inventory=read(ra/'parts.jsonl',131072)
    ids=reader.records(inventory)
    anchors={k:files[k] for k in c.BOUND}
    anchors.update({'transport.json':read(ra/'transport.json',131072),'retry.json':read(d/'retry.json',65536)})
    report=load(anchors['transport.json'])
    rows=report['fragments']
    need(report['scope']=='private-capture-transport-only' and report['run']==RUN and
         report['capture_sha256']==h==ids[0]['sha256'] and report['manifest_sha256']==sha(files['SHA256SUMS']) and
         report['parts_sha256']==sha(inventory) and report['capture_bytes']==len(raw) and
         report['files']==len(c.FILES) and len(rows)==len(ids),'transport')
    offset=0
    for i,(ref,x) in enumerate(zip(ids,rows)):
        stop=offset+x['bytes']
        need(offset<stop<=len(raw) and x['index']==i and x['uid']==ref['uid'] and
             sha(raw[offset:stop])==x['part_sha256'],'fragment')
        offset=stop
    need(offset==len(raw),'fragment coverage')
    return attempt,h,target,anchors

def native(d,k,attempt):
    origin=d.parent/(C05+'-run')
    v=checked(origin/k,c.PIN[k])
    return guard(v,attempt).encode()

def prepare(o):
    d=o.directory.resolve(strict=True)
    attempt,h,pod,anchors=private(d,o.cluster_uid,o.copies)
    num=attempt[-2:]
    ev=d/'reassembled'/('close-c'+num)
    ev.mkdir(mode=0o700,exist_ok=True)
    need(not ev.is_symlink() and ev.resolve().parent==d/'reassembled','evidence directory')
    mode=o.stage
    target=ev/{'snapshot':'snapshot.tar','quiesce':'retire.json','access':'access.txt',
               'inspect':'inventory'+num+'.json','kept':'access-kept'+num+'.txt'}[mode]
    env=dict(KUBE_SYSTEM_UID=o.cluster_uid,COPY_A_SHA256=h,COPY_B_SHA256=h)
    if mode=='snapshot':
        inputs=dict(anchors)
        script='close-snapshot.sh'
        inputs[script]=native(d,script,attempt)
        command='bash '+script
    else:
        snapshot=read(ev/'snapshot.tar',350000)
        c.checked_digest(snapshot,o.snap)
        inputs=c.inspect(snapshot,anchors,h)
        env['SNAP_A_SHA256']=env['SNAP_B_SHA256']=sha(inputs['SHA256SUMS'])
        if mode in ('access','quiesce'):
            inputs['close.sh']=native(d,'close.sh',attempt)
            inputs['retire.sh']=checked(PILOT/'retire.sh',c.PIN['retire.sh']).encode()
            command='bash close.sh '+mode
            if mode=='access':
                body=read(ev/'retire.json',8192)
                c.check_retire(body,h,pod)
                env['RETIRE_A_SHA256']=env['RETIRE_B_SHA256']=c.checked_digest(body,o.retire)
                inputs['retire.json']=body
        else:
            need(not (ev/'retire.json').exists() and not (ev/'access.txt').exists(),'retirement already recorded')
            env['REGISTRY']=load(inputs['settings.json'])['images']['agent'].split('/')[0]
            need(re.fullmatch(r'[a-z0-9]{5,50}\.azurecr\.io',env['REGISTRY']),'registry')
            files=retained(attempt)
            script='inspect.sh' if mode=='inspect' else 'access.sh'
            for k in (script,'inspect_pins.py'):inputs[k]=files[k]
            command='bash '+script
            if mode=='kept':
                name='inventory'+num+'.json'
                body=read(ev/name,65000)
                env['INSPECT_A_SHA256']=env['INSPECT_B_SHA256']=c.checked_digest(body,o.inventory)
                v=load(body)
                need(v['archives_sha256']==h and v['snapshot_manifest_sha256']==env['SNAP_A_SHA256'] and
                     v['pod']==pod and v['retry']==attempt and v['retirement']=='not-certified' and
                     v['probe_sha256']==sha(files['inspect_pins.py']) and v['probe']['retained_inventory_verified'] is True,'inventory')
                inputs[name]=body
    if o.finish:
        value=read(target,350000)
        out=dict(File=str(target),SHA256=sha(value),Stage=mode)
        if mode=='snapshot':
            out['ManifestSHA256']=sha(c.inspect(value,anchors,h)['SHA256SUMS'])
        elif mode=='quiesce':
            c.check_retire(value,h,pod)
        elif mode=='inspect':
            v=load(value)
            need(v['retry']==attempt and v['retirement']=='not-certified' and v['pod']==pod and
                 v['probe']['retained_inventory_verified'] is True and v['probe']['pins_removed'] is False,
                 'unknown inventory, no closure')
        else:
            need(value.strip().endswith(b'verified withdrawal of named permissions; no namespace, journal, state or Secret removed'),
                 'unexpected closure response')
        return out
    need(not target.exists() and not target.is_symlink(),'output already present')
    folder=Path(tempfile.mkdtemp(dir=ev,prefix='input-'+mode+'-'))
    paths=[]
    for name in sorted(inputs):
        f=folder/name
        save(f,inputs[name])
        paths.append(str(f))
    return dict(File=str(target),Files=paths,Command=' '.join(k+'='+v for k,v in env.items())+' '+command)

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--stage',choices=['snapshot','quiesce','access','inspect','kept'],required=True)
    cli.add_argument('--directory',type=Path,required=True)
    cli.add_argument('--cluster-uid',required=True)
    for k in ('copies','snap','retire','inventory'):
        cli.add_argument('--'+k,nargs=2,required=k=='copies',default=[])
    cli.add_argument('--finish',action='store_true')
    print(json.dumps(prepare(cli.parse_args())))
