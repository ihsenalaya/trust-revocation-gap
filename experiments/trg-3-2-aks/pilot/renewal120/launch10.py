"""Private 120 s control on the original node; C08 and C09 are immutable."""
import argparse, json, hashlib, sys, types
from pathlib import Path
HERE=Path(__file__).resolve().parent
P=HERE.parent
sys.path.insert(0,str(HERE))
from replay import load,need,one,prep,mod
m=load()
r=m.r
sha=prep.sha
C08='trg32-pilot-c-08'
C09='trg32-pilot-c-09'
C10='trg32-pilot-c-10'
SRC08='7d1eef2a5eabeed61f47455174d02b219a4af325c61f29f1d26b0c9813ecc68c'
SNAP08='8b0cfb3b0e7fa6e6330452f9f1665f33cbdb1b5d5bc5c83bfa07222de1384a6b'
INV08='21a5e8b990dcbfcc9920bece50769e493fc713e04cc9e7e6b5783d1d0cf5ad57'
PINS={'10-rights.json':'8495b09749ef56210eb1b41788e338f9b589a2862ea0cca88b86ae52df334c36',
      '30-guard.json':'9fe400691e7163bbf918af680eebe792dfd55d859efe2267de4d7200246539e5',
      '50-control.json':'954b1ad8ec51b7a7b41b93a4a4c4afbd68cbc2f7b47b0db853e0e75dbc868250',
      '60-witness.json':'478b60791516cfc1ca2cf91a44a05905e10c527ba8fc23eee19a5ab6a37f5b1c',
      'agent-template.json':'79db51a35ff8c5d7dd509af5745b7dbe468f1fdf31c000e2a1a1ee4403f9e399'}
SH={'start.sh':'251505a2b9d985ffb750982afa06e2ba2dbf11f271e921dfb21fea13c0cc840e',
    'check.sh':'99d899770b29ea19546c0a8c38f4f908e931bf39c2d251e862d3d9aa28af9998',
    'attach.sh':'768e318e6b9a073dd92872f898f05e9b581d95b157a056858b9f0dc645f3e4e8',
    'drive.sh':'b231226783867c0465bf73d3cacdaf88a651d39d1ec43c2985c40e71760886b6'}
def packed(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'
def write(d,files):
    need(all(not (d/k).exists() for k in files),'output exists')
    for k,data in files.items():
        with (d/k).open('xb') as f:f.write(data)
def make(i=10):
    need(i==10,'attempt')
    f=P/'transport_pending.py'
    s=prep.pinned(f,'7e47afaeb0ec1b17501aa87ec5ea5f1e1c3aace6ba35b42c522c91cf54f451c0')
    src=one(s,'i not in (6,7)','i!=10')
    capture,part,v=mod(f,src).make(10)
    return capture.replace('duration_s"]==80','duration_s"]==192').replace('1e-9+85','1e-9+197'),part,v

def segment(s,a,b,new):
    start=s.index(a)
    return one(s,s[start:s.index(b,start)],new)

def scripts(work):
    a=work/(C08+'-run')
    scripts={k:prep.pinned(a/k,v) for k,v in SH.items()}
    guard=(HERE/'protect-b.sh').read_text()
    check=scripts['check.sh']
    check=one(check,'# Read held projections and original templates after C07.', '# Read C08 sealed boundary and C09 independent sibling at rest.')
    check=one(check,'and .plan=="{}"','and (.plan|fromjson|.run=="'+C08+'")')
    check=one(check,'.Generation==197','.Generation==233')
    check=one(check,'scope\njq -e',guard+'scope\nguard_b both\njq -e')
    check=one(check,' k -n "$ns" get deployments -o json > "$tmp/deploy.json"', ''' k -n "$ns" get deployments -o json |jq -ce --arg space "$ns" --slurpfile b basis.json '
   if $space=="trg31-protected" then
    select((.items|length)==2 and any(.items[];.metadata.name=="target-b" and .metadata.uid==$b[0].sibling.target.uid and
      .spec==$b[0].sibling.target.spec and .metadata.deletionTimestamp==null and (.status.replicas//0)==0))|
    .items|=map(select(.metadata.name!="target-b"))
   else . end' > "$tmp/deploy.json"''')
    check=segment(check,'\nfor kind in networkpolicies.', '\nscope\nagain=', '\nguard_b both')
    scripts['check.sh']=check
    start=scripts['start.sh']
    original=prep.pinned(work/'trg32-pilot-c-06-run'/'start.sh','5d23ee6f4050b367f32051fafbdfbba8f77c7245ab5d2ff998f95a77e0e82603')
    hold=original[original.index('stage=hold'):original.index('stage=placement')]
    start=segment(start,'stage=hold','stage=placement',hold)
    start=segment(start,'\nfor kind in networkpolicies.', '\nscope\nsame_guard\nactivate target', '\n'+guard+'guard_b only-b')
    start=one(start,'activate observer\nstage=activated','activate observer\nguard_b only-b\nstage=activated')
    scripts['start.sh']=start
    scripts['attach.sh']=one(scripts['attach.sh'],C08,C10)
    drive=one(scripts['drive.sh'],C08,C10)
    scripts['drive.sh']=drive.replace('duration_s:80','duration_s:192').replace('sleep_until 10\n','sleep_until 122\n').replace('timeout=110s','timeout=135s')
    scripts['capture.sh'],scripts['read-part.sh'],_=make()
    return {k:v.encode() for k,v in scripts.items()}

def ps(work):
    s=prep.pinned(work/'Steps08.ps1','0d76957006b39534e13b6a854a0ce1bc8282fc37a9039263999114104fa96d63')
    s=one(s,"'pilot'/'resume08'","'pilot'/'renewal120'")
    s=one(s,'    import transport\n    m=transport.make(8)[2]', '    import launch10\n    m=launch10.make(10)[2]')
    return s.replace(C08,C10).replace('C08','C10').replace('Trg08','Trg10').replace('TRG08','TRG10').replace(' -ne 197',' -ne 233').replace("'renewal2'","'renewal120'").encode()

def a_identity(work):
    a=work/(C08+'-run')
    c,i,ids,grants,basis,targets,archive=m.l.seed.ancestor(a,[SRC08]*2)
    hold=a/'reassembled'/'close-c08'
    need(sha((hold/'snapshot.tar').read_bytes())==SNAP08 and
         sha((hold/'inventory08.json').read_bytes())==INV08,'C08 closure')
    report=r.read(hold/'inventory08.json')
    proof=report['probe']
    need(proof['retained_inventory_verified'] and proof['first']==proof['second'] and
         proof['first']['pins']['trg32']['count']==4 and proof['first']['gates']['count']==3 and
         proof['first']['pins']['trg32']['pod_uid']==targets[-1] and report['archives_sha256']==archive,'pins lineage')
    need(len(targets)==len(set(targets))==4 and archive==SRC08 and
         json.loads(basis['journal']['data']['record'])['Generation']==233,'C08 generation')
    predecessor=dict(scope=i['run'],attempt=C10,continuation_of=C08,revision='renewal120',retry_of=None,
                     previous_rv=basis['journal']['rv'],journal_uid=i['journal_uid'],prior_generation=233,
                     prior_record_sha256=sha(basis['journal']['data']['record'].encode()),
                     prior_agent=c['images']['agent'],agent=c['images']['agent'],
                     prior_capture_sha256=SRC08,prior_snapshot_sha256=SNAP08,prior_inventory_hash=INV08,
                     prior_retry_sha256=sha((a/'retry.json').read_bytes()),prior_pods=targets,prior_pod=targets[-1],
                     prior_pins='retained-not-certified')
    extra={k:prep.pinned(a/k,h).encode() for k,h in PINS.items()}
    at=json.loads(extra['agent-template.json'])
    for obj in at['items']:
        binary,=obj['spec']['containers']
        e,=[z for z in binary['env'] if z['name']=='TRG32_RUN']
        need(e['value']==C08 and binary['image']==c['images']['agent'],'agent')
        e['value']=C10
    extra['agent-template.json']=packed(at)
    return c,i,basis,predecessor,extra

def sibling(work,copies,basis):
    d=work/(C09+'-run')
    src=d/'reassembled'
    b=(src/'capture.tgz').read_bytes()
    need(sha(b)==copies[0]==copies[1],'unverified C09')
    parts=m.l.parts()
    files=parts.unpack(b)
    parts.identify(files)
    get=lambda n:parts.load(files[n+'.json'])
    p=r.read(d/'prefix.json')
    c,i=get('settings'),get('inventory')
    need(p['inventory']==i and p['settings']==c and p['scope']==i['run']==c['run']==C09
         and i['journal_uid']!=basis['journal']['uid'] and r.read(d/'basis.json')==basis,'sibling scope')
    need(all((src/'capture'/k).read_bytes()==v for k,v in files.items()),'C09 extraction')
    m.chain(c,i,p,list(m.q.old.read_commits(src/'capture'/'controller.jsonl')),get('journal'))
    def pin(obj):
        return dict(uid=obj['metadata']['uid'],rv=obj['metadata']['resourceVersion'],data=obj['data'])
    local=[]
    for n in ('trg31-anchor','trg31-decision'):
        obj=get(n)
        need(obj['metadata']['name']==n+'-b','C09 identity')
        local.append(dict(name=n+'-b',**pin(obj)))
    policies=[]
    for n in ('np','cnp'):
        obj=get(n)
        md=obj['metadata']
        need(md['ownerReferences'][0]['uid']==i['assessment_uid'] and md['name'].endswith('-target-b'),'C09 policy')
        policies.append(dict(name=md['name'],uid=md['uid'],owners=md['ownerReferences'],labels=md['labels'],spec=obj['spec']))
    need(local[1]['data']['state']=='REVOKED' and local[1]['data']['operational']=='applied'
         and local[0]['data']['record']==get('journal')['data']['record'] and
         get('assessment')['status']['trustState']=='REVOKED' and get('assessment')['spec']==p['ata'],'B withdrawal')
    return dict(journal=pin(get('journal')),local=local,policies=policies,target=p['deployed']['target-b'],
                ata=dict(uid=i['assessment_uid'],spec=p['ata']),archive=sha(b))

def documents(work,copies):
    c,i,b,t,out=a_identity(work)
    b['sibling']=sibling(work,copies,b)
    t['sibling_archive']=b['sibling']['archive']
    out.update({'settings.json':packed(c),'inventory.json':packed(i),'basis.json':packed(b),
                'predecessor.json':packed(t),'Steps10.ps1':ps(work)},**scripts(work))
    return out

def validate(d):
    need(d.name==C10+'-run','private scope')
    t=r.read(d/'predecessor.json')
    expected=documents(d.parent,[t['sibling_archive']]*2)
    need(all((d/k).read_bytes()==v for k,v in expected.items()),'precheck inputs')
    c,i,b=(r.read(d/(k+'.json')) for k in ('settings','inventory','basis'))
    raw=(d/'prefix.json').read_bytes()
    p=r.read(d/'prefix.json')
    need(p['kind']=='prefix-32-quiesced-v1' and p['run']==c['run']==i['run'] and p['inventory']==i and
         p['journal']==b['journal'] and p['local']==b['local'] and
         p['ata']['uid']==i['assessment_uid'] and p['ata']['generation']==b['ata']['generation'] and
         p['ata']['status']['trustState']=='REVOKED' and p['ata']['status']['observedGeneration']==p['ata']['generation']
         and p['probes']==[dict(ns=n,**b['probes'][n])for n in sorted(b['probes'])]
         and [{k:y[k]for k in ('ns','uid','name')}for y in p['deployments']]==sorted(b['deployments'],key=lambda x:x['name'])
         and all(y['generation']>0 and y['rv'] for y in p['deployments']),'C10 precheck mismatch')
    rec=m.q.r.verify(p['journal'],c,i)
    need(rec['Generation']==233 and rec['State']=='REVOKED' and sha(p['journal']['data']['record'].encode())==t['prior_record_sha256'],
         'changed authority')
    return c,i,p,dict(t,prefix_sha256=sha(raw))

def bound(d):
    c,i,p,t=validate(d)
    retry=packed(t)
    names=['settings.json','inventory.json','prefix.json','basis.json','retry.json','check.sh','10-rights.json',
           '30-guard.json','50-control.json','60-witness.json','agent-template.json','attach.sh','start.sh']
    sums=''.join(sha(retry if k=='retry.json' else (d/k).read_bytes())+'  '+k+'\n' for k in sorted(names)).encode()
    return {'retry.json':retry,'RETRY_SHA256SUMS':sums}

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('stage',choices=('seed','bind','assemble'))
    cli.add_argument('path',type=Path)
    cli.add_argument('--copies09',nargs=2)
    args=cli.parse_args()
    d=args.path.resolve()
    need(d.name==C10+'-run','destination')
    if args.stage=='seed':
        need(args.copies09,'two C09 copies')
        docs=documents(d.parent,args.copies09)
        d.mkdir(mode=0o700,parents=False,exist_ok=False)
        write(d,docs)
        print('C10 seed; C08 g233 and sibling denial checked')
    elif args.stage=='bind':
        write(d,bound(d))
        print(sha((d/'prefix.json').read_bytes()))
    else:
        print(make()[2].process(d/'parts',d/'reassembled'))
