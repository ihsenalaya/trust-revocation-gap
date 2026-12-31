"""C21 and C22. Old signed denials are inputs, never current-node clock readings."""
from pathlib import Path
import hashlib, json, re, sys
D=Path(__file__).resolve().parent
BASE=D.parent/'mixed16'
sys.path.insert(0,str(BASE/'resume18'))
import pins18 as prev
from pins18 import read, change
IMAGES=dict(probe='d6b8c659fea578c2cc87bffd9b1ca43561ff164f6f00b269dde957ccf299d51a',
            controller='568b75d8c0ac82e1ae56e07410bc22763a60d7e77b7a0a406a772af212d43e8f',
            agent='da2c7cadb9cc65499993fc877cfdc73933e844d80f018e8733a3cafcff441b30',
            observer='580417d880752f41d82a5047528110b0dffceafc208b67daed89e8777a4332e3')
PLAN={21:'2d72ed94382c5480a737eb2db6e9298653be988e1187091c959f78d16dfa0e06',
      22:'17b86ced3fe8793a1c5a50bc42aeccd6f0829db4ea41a2bc474e67819a5321e0'}
HISTORY={**prev.HISTORY,
    18:('23bb59787a6d424d46963cfd6fa810e56f9b9f88f3eeacdfda209bc1e15839c3',
        'aedaadb8e21ed2f287043825f470a4c677baa54678963be53226d3d5e17cd994',
        'ee44d452c3fd2fd8363dc72be3500c936d4a9283cd57e5624870cef1f9bd3e76'),
    19:('8dc34d6dc9d435dd02be13f2b6ddf6067d31bf460db7a94849321ba6a991f0e0',
        'ec21be11746624e40020cb6b4b5c51a39e9fb7853758f2f5afe561d118fa8d6d',
        'b334100d067f870a600f7683eebf87e903a15d12fae67c7cbbe54feba65bfdee'),
    20:('440f9323f088f64621dd0d2836ad3f3935de980a34f67609a3d3cd457bad28b8',
        'a3c33b961dc2de59a04b6964f2bc9f5012dfbb38b04aae91abfe7d5a90239fcd',
        '5dfde047026a989e462095246b8bc3f077f3a13eddb313904a7298b37de3a061')}

FIELDS=('nodes','node_uids','boots')
def require(test,why):
    if not test:raise ValueError(why)
def transition(w):
    # Freeze two separate boot domains, tied to the same worker placements.
    samples=[];result={}
    for n,key in ((3,'old'),(4,'current')):
        f=w/f'node-inventory-round{n}.private'
        require(f.is_file() and not f.is_symlink() and f.stat().st_size<=65536,'worker receipt')
        raw=f.read_bytes()
        rows=json.loads(raw)
        require(len(rows)==2 and all(r['ready'] is True and r['pressures']==[] and r['provider']
             and re.fullmatch('aks-[a-z0-9-]+',r['n']) and all(re.fullmatch(
             '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}',r[k]) for k in ('uid','boot'))
             for r in rows) and all(rows[0][k]!=rows[1][k] for k in ('n','uid','boot','provider')),
             'two independent ready workers')
        samples.append(rows)
        result[key]={a:[r[b] for r in rows] for a,b in zip(FIELDS,('n','uid','boot'))}
        result[key+'_sha256']=hashlib.sha256(raw).hexdigest()
    for old,new in zip(*samples):
        require(all(old[k]==new[k] for k in ('n','provider','max','sku','region','pool','k8s','kernel')),
                'worker placement or version drift')
    require(set(result['old']['boots']).isdisjoint(result['current']['boots']),'new boot required')
    return result

def assignment(t,n,old,cur):
    require(n in PLAN,'trial')
    for k in FIELDS:
        require(t['old'][k]==old[k],'old worker '+k)
        require(t['current'][k][::1 if n==21 else -1]==cur[k],'new worker '+k)
    for k in ('cluster_uid','namespace_uid','system_uid','controls_uid'):
        require(old[k]==cur[k],'cluster or namespace transition')

def shell(name):
    s=change(read('identity/'+name),
             '.=="trg32-pilot-c-16" or .=="trg32-pilot-c-17"',
             '.=="trg32-pilot-c-21" or .=="trg32-pilot-c-22"')
    if name=='scope.sh':
        s=change(s,'check old_journals',"""check workers
k get nodes -o json |jq -e --slurpfile b basis.json '
  .items as $r | $b[0].worker_transition.current as $c |
  ($r|length)==2 and all(range(0;2);. as $i|
    any($r[];.metadata.name==$c.nodes[$i] and .metadata.uid==$c.node_uids[$i] and
        .metadata.deletionTimestamp==null and .status.nodeInfo.bootID==$c.boots[$i] and
        .metadata.labels["kubernetes.io/hostname"]==.metadata.name and
        any(.status.conditions[];.type=="Ready" and .status=="True")))' >/dev/null
check old_journals""")
    return s.encode()
