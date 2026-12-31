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
AMENDMENT='reauth21-workers/v2'
INVENTORY={3:'fb14935e42a4b14f7d0e64e921f495b076c45d05464f6349953c8be86c3037ec',
           4:'8a1267093e7f2f92bb0560e374effb917cc53c4efee5dd0922a02fffedf59adc'}
ARM='eda48da55cba1e99f37cb70bde6adf90044340d44a32c02a96ccc53a595d1d91'
VMSS='b0d7615b111114d6923cea5e5bd6cdf396f61eed721a9f057b428565989a3967'

def transition(w):
    # The worker names, UIDs, VM IDs and clocks belong to separate populations.
    samples=[];result={}
    for n,key in ((3,'old'),(4,'current')):
        f=w/f'node-inventory-round{n}.private'
        require(f.is_file() and not f.is_symlink() and f.stat().st_size<=65536,'worker receipt')
        raw=f.read_bytes()
        require(hashlib.sha256(raw).hexdigest()==INVENTORY[n],'unexpected worker inventory')
        rows=json.loads(raw)
        require(len(rows)==2 and all(r['ready'] is True and r['pressures']==[] and r['provider']
             and re.fullmatch('aks-[a-z0-9-]+',r['n']) and all(re.fullmatch(
             '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}',r[k]) for k in ('uid','boot'))
             for r in rows) and all(rows[0][k]!=rows[1][k] for k in ('n','uid','boot','provider')),
             'two independent ready workers')
        samples.append(rows)
        result[key]={a:[r[b] for r in rows] for a,b in zip(FIELDS,('n','uid','boot'))}
        result[key+'_sha256']=hashlib.sha256(raw).hexdigest()
    allrows=samples[0]+samples[1]
    require(all(len({r[k] for r in allrows})==4 for k in ('n','uid','boot','provider')),'worker reuse')
    for row in allrows:
        require(all(row[k]==allrows[0][k] for k in ('max','sku','region','pool','k8s','kernel')),
                'pool or worker version drift')
        vmss,kind,index=row['provider'].rsplit('/',2)
        require(hashlib.sha256(vmss.encode()).hexdigest()==VMSS and kind=='virtualMachines'
                and re.fullmatch('[0-9]+',index) and vmss.startswith('azure:///subscriptions/'),
                'unexpected ARM parent')
        name=vmss.rsplit('/',1)[1]
        require(name.startswith('aks-'+row['pool']+'-') and row['n'][:-6]==name and
                int(row['n'][-6:],36)==int(index),'VMSS instance name')
    f=w/'basis-workers-21.private'
    require(f.is_file() and not f.is_symlink() and f.stat().st_size<=65536,'ARM receipt')
    arm=f.read_bytes()
    require(hashlib.sha256(arm).hexdigest()==ARM,'ARM receipt drift')
    att=json.loads(arm)
    require(att['source3'].lower()==INVENTORY[3] and att['source4'].lower()==INVENTORY[4]
            and len(att['rows'])==len({v['vm'] for v in att['rows']})==2,'ARM inventory')
    for v,row in zip(att['rows'],samples[1]):
        require(v['state']=='Succeeded' and v['node']==row['n'] and v['uid']==row['uid']
                and v['boot']==row['boot'] and v['arm'].lower()==row['provider'][8:].lower(),
                'AKS worker and ARM receipt mismatch')
    result.update(amendment=AMENDMENT,vmss_sha256=VMSS,arm_sha256=ARM,
                  current_providers=[r['provider'] for r in samples[1]])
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
        .spec.providerID==$b[0].worker_transition.current_providers[$i] and
        .metadata.labels["kubernetes.io/hostname"]==.metadata.name and
        any(.status.conditions[];.type=="Ready" and .status=="True")))' >/dev/null
check old_journals""")
    return s.encode()
