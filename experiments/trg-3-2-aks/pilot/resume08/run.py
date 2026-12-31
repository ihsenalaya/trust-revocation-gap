"""C08 on the original node only. Keep the 197 withdrawal and require a new signed grant."""
from pathlib import Path
import argparse
import re
import sys
import types
from hashlib import sha256
HERE=Path(__file__).resolve().parent
PILOT=HERE.parent
OLD=PILOT/'pending'
sys.path[:0]=[str(HERE),str(OLD)]
def source(f,h):
    data=f.read_bytes().replace(b'\r\n',b'\n')
    if sha256(data).hexdigest()!=h:raise ValueError('input changed: '+f.name)
    return data.decode()
for path,h in [('activate.py','3f8257a59559b328a6e683cd87ea4d926019fd0543616c10684e50dfab68142b'),
               ('prepare.sh','8e8ba7e8555b41c0c9e4697271728cc72be6dcb86292998c93cfd2df546a716d'),
               ('resume.py','ecb520b8bf3ae08187b2385674968844bc28a0119d3cfb2a260f99c64a021e71')]:
    source(OLD/path,h)
import resume as p
from resume import (read,load,save,encoded,sha,signed,render,r,need,C05,C06,C07,
                    NAMES,RUN,PENDING,UID,archive)
from activate import scripts as inherited,one,section
from transport import make
C08='trg32-pilot-c-08'
AGENT='/trg/ag32renewal@sha256:8b4015a4fc11c55e2219172058d18ac5e720a97ace5e504ead501c580aea5a1f'
C06_SHA=('a7713db7efe87da8b750ed2b9f3ffdeccc5804260c917b731db0c5aeed782fda',
         '88011457aaecd4843928097b07025a7019fca437f551f1ada8cf95f52ecce82a',
         'a7414057c19ed677b97ee04eb785b2e7342684548cccf98502935ef5cc24c615')
C07_SHA=('b8ee192f3ced5ab6c5d7f740c178a5b260f0f7ed907c1112fc75f522fe1b5fb0',
         '73b1b0a87beb8ebee0e347282a8380f41f890cced469c60305f51b7ecb0c639c',
         '7de3291fe3c75d95f348924635b17ecbbfd4876bcffb7b7be2277a9396af2481')
SCOPE='b3f02a25d4c9e998570c75a6bf575b18871b56b5c9385bb388b5077ff3db02e2'

def controls(c07,copies):
    src=PILOT/'recover07'/'render.py'
    reader=types.ModuleType('c07_incident')
    reader.__file__=str(src)
    exec(compile(source(src,'783b6b0997bd6a37dd9fff467478d552175473e71ffc94fa49a4aca5bbb11c62'),str(src),'exec'),reader.__dict__)
    scope=reader.scope(c07,copies[0])
    need(sha(encoded(scope))==SCOPE,'wrong incident scope')
    path=c07/'recover'
    need(sha(read(path/'scope07.json',200000))==SCOPE and
         sha(read(path/'withdraw07.sh',50000))=='a6af9e62b15f0ad6d5733d399d425d497725ed0f0187e9e6057afcaadbc89e7f','withdrawal code')
    raw=[read(path/k,60000)for k in ('snapshot07.json','restore07.json')]
    need(tuple(archive.checked_digest(v,h)for v,h in zip(raw,copies[1:]))==C07_SHA[1:],'incident links')
    pre,end=map(load,raw)
    need(pre['attempt']==C07 and pre['stage']=='source-grant' and pre['generation']==197 and pre['scope_sha256']==SCOPE
         and len(pre['rights'])==20 and len(pre['pods'])==3 and len(pre['deployments'])==7
         and end==dict(attempt=C07,outcome='aborted-before-activation',scope_sha256=SCOPE,snapshot_sha256=C07_SHA[1],
                       generation=197,withdrawn=True,plan='hold',authorization='REVOKED',target_replicas=0,
                       restored_placements=7,agent_created=False),'incomplete recovery')
    return scope,pre

def history(prior,pairs):
    need(prior.name==C06+'-run' and len(pairs)==6 and
         all(len(g)==2 and all(v.lower()==h for v in g)for g,h in zip(pairs,C06_SHA+C07_SHA)),'wrong predecessors')
    cfg,inv,basis,t=p.history(prior,C06,*pairs[:3])
    need(t['prior_generation']==197 and t['prior_pins']=='retained-not-certified' and
         t['prior_agent']==cfg['images']['agent'] and cfg['images']['agent'].endswith(PENDING),'not sealed at 197')
    c07=prior.parent/(C07+'-run')
    scope,pre=controls(c07,pairs[3:])
    i=dict(scope['inventory'])
    for k in ('nodes','node_uids','boots'):i[k]=i[k][::-1]
    need(inv==i and cfg['nodes'][0]==basis['node'] and cfg['images']==scope['images'] and
         all(scope[k]==basis[k] for k in ('journal','local','policies','ata')),'wrong scope')
    need(load(read(c07/'retry.json',65536))==dict(t,agent=t['prior_agent'],
         prefix_sha256=sha(read(c07/'prefix.json',65536))),'C07 not bound to C06')
    target=load(read(prior/'log-start'/'target0.json',90000))
    x=scope['target']
    x['template']['spec']['nodeSelector']['kubernetes.io/hostname']=basis['node']
    need(target['spec']==x and target['metadata']['uid']==inv['workload_uid'],'not original template')
    for ns in NAMES:
        hold=scope['probes'][ns]
        old=basis['probes'][ns]
        need(hold['uid']==old['uid'] and hold['ns']==ns and hold['rv']!=old['rv'],'hold history')
        basis['probes'][ns]=dict(uid=hold['uid'],rv=hold['rv'])
    basis.update(plan='{}',template=target['spec']['template'],
                 spec_sha256={v['name']:v['spec']for v in pre['deployments']})
    t.update(attempt=C08,revision='renewal2',interrupted=C07,incident_sha256=C07_SHA[0],
             pre_sha256=C07_SHA[1],restore_sha256=C07_SHA[2],interrupted_retry_sha256=sha(read(c07/'retry.json',65536)),
             reason='independent renewal read control after restored placement')
    return cfg,inv,basis,t

def check_script():
    s=source(OLD/'check.sh','6e8edb1e597000dc67570d82f51bfb19b1ab1cae931e56a86d7b2a6288153cc3')
    s=one(s,'# Non-mutating read of the previous C05/C06 boundary.', '# Read held projections and original templates after C07.')
    s=one(s,'scope\njournal >', '''scope
jq -e --slurpfile i "$inv" '.node==$i[0].nodes[0] and .plan=="{}" and
 .template.spec.nodeSelector["kubernetes.io/hostname"]==.node and
 (.journal.data.record|fromjson|.Generation==197 and .State=="REVOKED") and
 (.deployments|length)==7 and (.spec_sha256|length)==7' "$old" >/dev/null
journal >''')
    s=one(s,' k -n "$ns" get deployments -o json |jq -ce', ''' k -n "$ns" get deployments -o json > "$tmp/deploy.json"
 jq -ce''')
    s=one(s,''' > "$tmp/$ns.dep"''',''' < "$tmp/deploy.json" > "$tmp/$ns.dep"
 jq -er '.[].name' "$tmp/$ns.dep" > "$tmp/deploy-names"
 while read -r name;do
   actual=$(jq -ceS --arg n "$name" --slurpfile b "$old" '
    .items[]|select(.metadata.name==$n and ($n!="target" or .spec.template==$b[0].template))|
    .spec|.replicas=0|.template.spec.nodeSelector["kubernetes.io/hostname"]=""' "$tmp/deploy.json"|sha256sum|cut -d' ' -f1)
   expected=$(jq -er --arg n "$name" '.spec_sha256[$n]' "$old")
   [[ $actual == "$expected" ]]
 done < "$tmp/deploy-names"''')
    return s.encode()

def documents(prior,pairs,image):
    cfg,i,b,t=history(prior,pairs)
    expected=cfg['images']['agent'].split('/')[0]+AGENT
    need(expected==image and re.fullmatch(r'[a-z0-9]{5,50}\.azurecr\.io/trg/[a-z0-9-]+@sha256:[0-9a-f]{64}',image),
         'expected published renewal agent')
    cfg['images']['agent']=t['agent']=image
    app=render.application(cfg,i)
    old=render.read(prior/'agent-template.json')
    for o in old['items']:
        co,=o['spec']['containers']
        need(co['image']==t['prior_agent'],'expected old image')
        co['image']=image
        v,=[v for v in co['env']if v['name']=='TRG32_RUN']
        need(v['value']==C06,'old agent attempt')
        v['value']=C08
    for o in app['agent-template']['items']:
        co,=o['spec']['containers']
        v,=[v for v in co['env']if v['name']=='TRG32_RUN']
        need(v['value']==RUN,'agent scope')
        v['value']=C08
        m,=[z for z in co['volumeMounts']if z['name']=='pins']
        need(m==dict(name='pins',mountPath='/sys/fs/bpf',readOnly=False),'pin mount')
        m['mountPath']='/trg32-pins'
    need(app['agent-template']==old,'agent spec changed outside image or attempt')
    src=render.opening(cfg,[])
    app['10-rights']=render.batch([x for k in ('10-access','15-journal','16-maintenance')
                                  for x in src[k]['items'] if x['kind'] in r.RIGHT],RUN)
    for k in ('10-rights','30-guard','50-control','60-witness'):
        need(app[k]==render.read(prior/(k+'.json')),'changed permissions or template '+k)
    return dict(settings=cfg,inventory=i,basis=b,predecessor=t,**{k:app[k]for k in
                ('10-rights','30-guard','50-control','60-witness','agent-template')})

def scripts(c05):
    files=inherited(c05,C08)
    s=files['start.sh'].decode()
    # Do not patch held plans into the same empty state. A new measurement
    # will CAS the fresh plan directly over each individually rechecked hold.
    s=section(s,'stage=hold','activate(){','''stage=hold
for space in trg31-system trg31-controls trg31-protected;do
 k -n "$space" get cm trg31-probes -o json |jq -ce --arg space "$space" --arg run "$run" --slurpfile b basis.json '
   $b[0].probes[$space] as $prior|
   select(.metadata.uid==$prior.uid and .metadata.resourceVersion==$prior.rv and .metadata.labels["trg32.io/pilot"]==$run and
     .metadata.deletionTimestamp==null and .data=={"plan.json":"{}"} and .immutable!=true and (.binaryData//{})=={})|
   {ns:$space,uid:.metadata.uid,rv:.metadata.resourceVersion}' > "$work/hold-$space.json"
done
stage=placement
jq -ce --arg node "$node" --slurpfile b basis.json '
 select($b[0].node==$node and .inventory.nodes[0]==$node and (.deployments|length)==7)|
 {deployments}' "$work/precheck.json" > "$work/staged.json"''')
    # The generation check and CAS already guard scaling. Also bind each
    # live model to its independently captured and restored spec hash.
    s=one(s,' patch=$(k -n "$space" get deployment "$role" -o json|jq -ce',
          ''' live=$(k -n "$space" get deployment "$role" -o json)
 expected=$(jq -er --arg n "$role" '.spec_sha256[$n]' basis.json)
 actual=$(jq -ceS '.spec|.replicas=0|.template.spec.nodeSelector["kubernetes.io/hostname"]=""' <<<"$live"|sha256sum|cut -d' ' -f1)
 [[ $actual == "$expected" ]]
 patch=$(jq -ce''')
    s=one(s,'''{op:"replace",path:"/spec/replicas",value:1}]')''',
          '''{op:"replace",path:"/spec/replicas",value:1}]' <<<"$live")''')
    s=one(s,'local role=$1 patch space','local role=$1 patch space live expected actual')
    files['start.sh']=s.encode()
    return files

def bind(d,prefix):
    vals=documents(d.parent/(C06+'-run'),[(h,h)for h in C06_SHA+C07_SHA],render.read(d/'settings.json')['images']['agent'])
    for key,v in vals.items():
        need(render.read(d/(key+'.json'))==v,'changed inputs '+key)
    c,i,b,t=(vals[k]for k in ('settings','inventory','basis','predecessor'))
    raw=read(prefix,65536)
    x=load(raw)
    need(x['kind']=='prefix-32-quiesced-v1' and x['run']==RUN and x['inventory']==i and
         x['journal']==b['journal'] and x['local']==b['local'] and
         x['ata']['uid']==i['assessment_uid'] and x['ata']['generation']==b['ata']['generation'] and
         x['ata']['status']['trustState']=='REVOKED' and x['ata']['status']['observedGeneration']==x['ata']['generation']
         and x['probes']==[dict(ns=n,**b['probes'][n])for n in NAMES]
         and [{k:y[k]for k in ('ns','uid','name')}for y in x['deployments']]==sorted(b['deployments'],key=lambda x:x['name'])
         and all(y['generation']>0 and y['rv'] for y in x['deployments']),'C08 precheck mismatch')
    rec=signed(x['journal'],c,i)
    need(rec['Generation']==197 and rec['State']=='REVOKED' and sha(x['journal']['data']['record'].encode())==t['prior_record_sha256'],
         'changed authority')
    need(read(d/'check.sh',32768)==check_script(),'changed precheck')
    if prefix.resolve()!=(d/'prefix.json').resolve():save(d/'prefix.json',raw)
    files=scripts(d.parent/(C05+'-run'))
    t['prefix_sha256']=sha(raw)
    files['retry.json']=encoded(t)
    for k,data in files.items():save(d/k,data)
    names=['settings.json','inventory.json','prefix.json','basis.json','retry.json','check.sh','10-rights.json',
           '30-guard.json','50-control.json','60-witness.json','agent-template.json','attach.sh','start.sh']
    save(d/'RETRY_SHA256SUMS',''.join(f'{sha((d/k).read_bytes())}  {k}\n' for k in sorted(names)).encode())
    print('bound',C08,'prefix',sha(raw))
    print('activation',' '.join(names+['RETRY_SHA256SUMS']))
    print('drive','drive.sh settings.json inventory.json status.json agent-created.jsonl source.json target.json guard.json plan.py hold-trg31-controls.json hold-trg31-protected.json hold-trg31-system.json')

def seed(args):
    prior=args.prior.resolve(strict=True)
    d=args.dest
    need(d.name==C08+'-run' and d.parent.resolve()==prior.parent,'wrong destination')
    pairs=[getattr(args,k)for k in FIELDS]
    v=documents(prior,pairs,args.agent)
    script=check_script()
    capture,part,_=make()
    d.mkdir(mode=0o700,parents=False,exist_ok=False)
    for k,value in v.items():render.write(d/(k+'.json'),value)
    for name,value in [('capture.sh',capture.encode()),('read-part.sh',part.encode()),('check.sh',script)]:
        save(d/name,value)
    print(C08,'seeded',sha((d/'basis.json').read_bytes()))
    print('precheck check.sh settings.json inventory.json basis.json')

FIELDS=('capture','snapshot','inventory','incident','pre','restore')
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    modes=cli.add_subparsers(dest='operation',required=True)
    a=modes.add_parser('seed')
    for k in ('prior','dest'):a.add_argument('--'+k,type=Path,required=True)
    for k in FIELDS:a.add_argument('--'+k,nargs=2,required=True)
    a.add_argument('--agent',required=True)
    a=modes.add_parser('bind')
    for k in ('directory','prefix'):a.add_argument('--'+k,type=Path,required=True)
    opt=cli.parse_args()
    if opt.operation=='seed':seed(opt)
    else:bind(opt.directory.resolve(strict=True),opt.prefix)
