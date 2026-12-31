"""C16/C17 only. Render the original idle01 schedule with new, dedicated signatures."""
from pathlib import Path
import hashlib

BASE = Path(__file__).resolve().parents[2] / 'idle32/launch'
PINS = {
    'build_idle.py': '196beacd2547aa8ba248835d2d0b449ef4c705cb3c9d2a7cdfc9189913e3f0f8',
    'test_idle.py': '0e9cd8e9bd9de62a42079dfcf84b8794b24b13662d37e8aa4244ff88330ebebd',
}
PLAN_PINS = {16:'f2ef54ad4513c390931721d4495a8cb004fd08113b0b5fe0d1a761deb32a1dab',
             17:'5b2ca27dfcd93aa832039ad6ee1adfcf54db49bebcdefd0b0372a8ae4c1ea85a'}
REF = {14: 'c1ad4f682f40128e1a0ce059b7937cd11f61db9a673c7d50f86bac38a7bda5b9',
       15: 'c55a13ab23e0a3cabd866123ec7115119a1065acd4cc906862ff39627baa4782'}
# The two trials use the same four immutable production digests.
IMAGES = {'probe': '168aea61abbc8fe13c7d9e0f3c48ecffdfbe6c07c6807d5c2a741870377200a8',
          'controller': 'a28d5ef38179f2aa410b9bfe466eb051f31f2afce54c350ce800e7b2f679c4bb',
          'agent': 'b7fa6d2654e1660cdec13c79bcfc4cc249b53a175feac2f658bd76e94b0f7e54',
          'observer': '5a389a14f28177536d85e87d9b06e3ddf33fbcdf706c417eabc7fb4a87be9f45'}


def source(key):
    data = (BASE/key).read_bytes().replace(b'\r\n', b'\n')
    if hashlib.sha256(data).hexdigest() != PINS[key]:
        raise ValueError('launcher source drift')
    return data.decode('utf-8')


def checked(text, before, after, count=1):
    if text.count(before) != count:
        raise ValueError('unexpected parent ' + before[:24])
    return text.replace(before, after)


def renderer():
    text = source('build_idle.py')
    for before, after, count in (
        ('(14, 15)', '(16, 17)', 2),
        ('n == 14', 'n == 16', 1),
        ('C14/C15', 'C16/C17', 1),
        ('idle32/v1', 'mixed16/v1', 2),
        ('renewal3-idle', 'renewal3-mixed16', 3),
        ("/'pilot'/'idle32'/'launch'", "/'pilot'/'mixed16'/'launch'", 1),
        ("PROBE = '5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b'",
         "PROBE = IMAGES['probe']", 1),
        ("pin = sha(plan(work, n))", "pin = sha(plan(work, n))\n    need(pin == PLAN_PINS[n], 'plan pin')",1),
        ("return rename(s, n), rename(att, n)", "return rename(s, n), attach_guard(rename(att, n))", 1),
        ("idle = image(c['images']['probe'])",
         "p, stage = checked_mounts(c, p, stage, n)\n    idle = image(c['images']['probe'])", 1),
        ("paths = {v['name']: v['hostPath']['path']", "agent_mount(spec,c,agent)\n        paths = {v['name']: v['hostPath']['path']", 1),
        ("return c, i, p, t", "independent(d,n,c,i,p,t)\n    return c, i, p, t", 1),
    ):
        text = checked(text, before, after, count)
    return text


def attach_guard(att):
    att = checked(att, '(.spec.volumes|length)==2', '''(.spec.volumes|length)==3 and
 ([.spec.volumes[]|select(.name=="auth")]==[{name:"auth",hostPath:{path:("/run/"+$r+"-auth"),type:"DirectoryOrCreate"}}]) and
 ([.spec.containers[0].volumeMounts[]|select(.name=="auth" or .mountPath=="/app-auth")]==[{name:"auth",mountPath:"/app-auth",readOnly:true}]) and
 ([.spec.containers[0].env[]|select(.name=="TRG32_AGENT_PUBLIC").value]==[$c[0].agent_public]) and
 all(.spec.initContainers[].volumeMounts[]?;.name!="auth" and .mountPath!="/app-auth")''')
    att = checked(att, '[["cg",$path,"Directory"]',
                  '[["auth","/run/"+$run+"-auth","DirectoryOrCreate"],["cg",$path,"Directory"]')
    return checked(att, 'any(.volumeMounts[];.name=="pins"', '''([.volumeMounts[]|select(.name=="auth" or .mountPath=="/app-auth")]==[{name:"auth",mountPath:"/app-auth"}]) and
 (if $role=="retire" then [.env[]|select(.name=="TRG32_AGENT_PUBLIC").value]==[$c[0].agent_public] else true end) and
 any(.volumeMounts[];.name=="pins"''')


def additions(c, role):
    links = {}
    if role in ('client','target','agent','retire'):
        links['volumes'] = dict(name='auth', hostPath=dict(path='/run/'+c['run']+'-auth', type='DirectoryOrCreate'))
        links['containers/0/volumeMounts'] = dict(name='auth', mountPath='/app-auth')
        if role in ('client','target'):
            links['containers/0/volumeMounts']['readOnly'] = True
    if role in ('client','target','webhook','retire'):
        links['containers/0/env'] = dict(name='TRG32_AGENT_PUBLIC', value=c['agent_public'])
    return links


def candidates(s,path):
    return s['containers'][0][path.split('/')[-1]] if path.startswith('containers/') else s[path]


def agent_mount(spec,c,agent):
    for path, obj in additions(c,'agent' if agent else 'retire').items():
        hits = [v for v in candidates(spec,path) if v['name']==obj['name'] or v.get('mountPath')=='/app-auth']
        need(hits == [obj], 'agent channel shape')


def checked_mounts(c,p,stage,n):
    # First verify the complete append-only change. The old validator then verifies
    # all remaining guarded replacements against the original /spec test.
    p, stage = copy.deepcopy(p), copy.deepcopy(stage)
    for key, entry in p['deployed'].items():
        role = 'target' if key == 'target'+suffix(n) else key
        spec = entry['spec']['template']['spec']
        delta = additions(c,role)
        if role != 'target':
            ops = stage[key]['patch']
            adds = [q for q in ops if q['op']=='add']
            expected = [dict(op='add',path='/spec/template/spec/'+k+'/-',value=v) for k,v in delta.items()]
            need(len(adds)==len(expected) and all(q in adds for q in expected),'scope of app change')
            if adds:
                pos = next(i for i,op in enumerate(ops) if op['op']=='add')
                need(all(any(t['op']=='test' and t['path']==path for t in ops[:pos])
                         for path in ('/spec','/metadata/uid','/metadata/resourceVersion')), 'unguarded append')
            stage[key]['patch'] = [q for q in ops if q['op']!='add']
        for path, obj in delta.items():
            members=candidates(spec,path)
            need(members and members[-1]==obj, 'unexpected app attachment')
            members.pop()
        need(not any(v.get('name')=='auth' or v.get('hostPath',{}).get('path','').endswith('-auth')
                     for v in spec.get('volumes',[])), 'unapproved receipt source')
        for co in spec['containers']+spec.get('initContainers',[]):
            need(not any(z['name']=='auth' or z['mountPath']=='/app-auth' for z in co.get('volumeMounts',[]))
                 and not any(z['name']=='TRG32_AGENT_PUBLIC' for z in co.get('env',[])), 'duplicate receipt access')
    return p,stage


def independent(d, n, c, i, p, t):
    """Check both prior authorizations, assignment, target steering and key rotation."""
    need(all(re.fullmatch('[a-f0-9]{64}',v) for v in IMAGES.values()), 'unpinned images')
    need(raw(d/'scope.sh') == raw(HERE.parent/'identity/scope.sh').replace(b'\r\n',b'\n'),
         'unexpected activation checks')
    history=read(d/'basis.json')
    need(t['prior_pods']==history['prior_pods'] and history['scope']==scope(n) and
         t['prior_archive']==history['previous'][-1]['archive_sha256'], 'target archive linkage')
    need(set(c['images']) == {'agent','controller','observer','source','gate','webhook','probe'},
         'image inventory')
    repos = {'agent':'idle32-agent','controller':'idle32-control','observer':'idle32-observer','probe':'d32-probes'}
    for role, name in repos.items():
        need(c['images'][role].endswith('/trg/'+name+'@sha256:'+IMAGES[role]), 'image mismatch ' + role)
    for k in REF:
        path = d.parent/(tag(k)+'-run')/'prefix.json'
        need(sha(raw(path)) == REF[k], 'reference prefix')
        prior = read(path)
        keys = ('decision_public','signer_public','agent_public')
        other = prior['settings']
        need(not {c[x] for x in keys}.intersection(other[x] for x in keys), 'existing keys')
        ids = ('journal_uid','assessment_uid','workload_uid')
        need(len({p['inventory'][x] for x in ids} | {prior['inventory'][x] for x in ids}) == 6, 'existing subject')
        need(prior['scope'] == tag(k) and c['images']['probe'] != other['images']['probe'], 'old probe')
        if k == n-2:
            need(all(i[x]==prior['inventory'][x] for x in ('nodes','node_uids','boots','cluster_uid',
                      'namespace_uid','system_uid','controls_uid')), 'assignment change')
            need(all(c[x]==other[x] for x in ('backend','action','placement','webhook_ca')) and
                 all(c['images'][x]==other['images'][x] for x in ('source','gate')), 'profile change')
    if n == 17:
        prior = read(d.parent/(tag(16)+'-run')/'prefix.json')
        need(prior['scope']==tag(16) and prior['kind']=='mixed16/v1' and
             prior['settings']['images']==c['images'] and
             not {c[x] for x in keys}.intersection(prior['settings'][x] for x in keys) and
             len({i[x] for x in ids} | {prior['inventory'][x] for x in ids}) == 6, 'A/B identity reuse')


exec(compile(renderer(), 'idle32-launch→mixed16', 'exec'), globals())
