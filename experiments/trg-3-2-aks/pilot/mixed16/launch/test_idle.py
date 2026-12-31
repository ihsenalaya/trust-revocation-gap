"""Exercise the inherited schedule, isolation, transport and identity checks off-cluster."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import build_idle as b


def jq_guards(work, n, script):
    """Run the actual jq guards on disposable in-memory template copies only."""
    import json,subprocess
    c={'run':b.scope(n),'images':{'agent':'agent','gate':'gate','probe':'probe'},'agent_public':'fixture'}
    names=['target','agent','retire']
    raw_agent=b.read(work/(b.tag(14)+'-run')/'agent-template.json')['items']
    base=work/(b.tag(14)+'-run')/'reassembled/capture'
    objs=[b.read(base/'target.json')]+[next(x for x in raw_agent if x['metadata']['name'].endswith('-'+k))
                                      for k in names[1:]]
    for role, src in zip(names,objs,strict=True):
        body=json.loads(json.dumps(src).replace(b.tag(14),b.scope(n)).replace('-i14',b.suffix(n)))
        spec=body['spec']
        main=spec['containers'][0]
        main['image']='probe' if role=='target' else 'agent'
        if role=='target':
            spec['nodeName']='worker'
            spec['initContainers'][0]['image']='gate'
            body['status']['initContainerStatuses'][0]['imageID']='gate'
            query=script.split('uid=$(jq -er',1)[1].split("'")[1]
        else:
            for f in spec['volumes']:
                if f['name']=='cg': f['hostPath']['path']='scope'
            for e in main['env']:
                if e['name']=='TRG32_TARGET_POD_UID':e['value']='pod'
                if e['name']=='TRG32_NODE_BOOT':e['value']='boot'
            main['env'] += [dict(name='TRG32_TARGET_CGROUP',value='scope'),
                            dict(name='TRG32_SELF_UID',valueFrom=dict(fieldRef=dict(apiVersion='v1',fieldPath='metadata.uid')))]
            query=script.split('verify(){',1)[1].split("'")[1]
        spec['nodeSelector']['kubernetes.io/hostname']='worker'
        for path, obj in b.additions(c,role).items():
            b.candidates(spec,path).append(obj)
        jq='''[.config] as $c | .config.run as $run | $run as $r | .role as $role |
          [{boots:["boot"],nodes:["worker"]}] as $i | "worker" as $n | "pod" as $uid |
          "scope" as $path | .pod | '''+query
        cmd=['jq','-e',jq] if sys.platform!='win32' else [
             'wsl.exe','-d','Ubuntu-22.04','--exec','bash','-c',
             'export PATH="$PATH:$HOME/.local/bin"; exec jq -e "$1"','_',jq]
        def accepted():
            r=subprocess.run(cmd,input=json.dumps(dict(config=c,role=role,pod=body)).encode(),capture_output=True)
            if r.returncode not in (0,1,4):raise ValueError('jq guard syntax')
            return r.returncode==0
        assert accepted(),role
        main['volumeMounts'][-1]['readOnly']=role!='target'
        assert not accepted(),role


text=b.source('test_idle.py')
text=text[:text.index('PINS =')]+'PINS = b.PLAN_PINS\n\n\n'+text[text.index('def reject('):]
text=text.replace('29-n','33-n').replace('(14, 15)','(16, 17)')
text=b.checked(text,'    def check():',"""    for key, entry in p['deployed'].items():
        role='target' if key=='target'+b.suffix(n) else key
        spec=entry['spec']['template']['spec']
        for path,obj in b.additions(p['settings'],role).items():
            b.candidates(spec,path).append(obj)
            if role!='target':
                stage[key]['patch'].append(dict(op='add',path='/spec/template/spec/'+path+'/-',value=obj))
    def check():""")
text=b.checked(text,"    stage['source']['patch'][0]['value'] = 'wrong'", """    row=stage['client']['patch']
    first_add=next(k for k,t in enumerate(row) if t['op']=='add')
    row.insert(0,row.pop(first_add))
    reject(check)
    row.insert(first_add,row.pop(0))
    row.append(copy.deepcopy(row[-1]))
    reject(check)
    row.pop()
    v=p['deployed']['target'+b.suffix(n)]['spec']['template']['spec']['containers'][0]['volumeMounts'][-1]
    v['readOnly']=False
    reject(check)
    v['readOnly']=True
    check()
    stage['source']['patch'][0]['value'] = 'wrong'""")
text=b.checked(text,'    assert ps.count(pin)',"""    assert "mixed16/v1" in start and "renewal3-mixed16" in start
    if syntax:jq_guards(work,n,attach)
    assert '(.spec.volumes|length)==3' in attach and 'mountPath:"/app-auth",readOnly:true' in attach
    assert "/'pilot'/'mixed16'/'launch'" in ps and "renewal3-mixed16" in ps
    for v in (14,15):
        reject(lambda: b.parts(v))
        reject(lambda: b.scope(v))
        assert not any(b.tag(v).encode() in x for x in docs.values())
    assert ps.count(pin)""")
if not b.PROBE:
    # Only for in-memory renderer tests. Production checks require the pinned digest.
    b.PROBE = '0'*64
    print('pre-build template test only')
exec(compile(text,'test-idle32→mixed16','exec'),globals())
