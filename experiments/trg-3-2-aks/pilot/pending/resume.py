"""Private preparation of the two serial Pending trials. This renderer has no network client."""
import argparse
from pathlib import Path
import re
import sys
import json
from hashlib import sha256

HERE=Path(__file__).resolve().parent
DIRECT=HERE.parent/'direct'
sys.path.insert(0,str(DIRECT))
import close_c05 as archive
import recovery as r
from parts import load,need,save,read,sha,UID,RUN,unpack,identify
from recovery import verify as signed,render

C05='trg32-pilot-c-05'
C06='trg32-pilot-c-06'
C07='trg32-pilot-c-07'
PENDING='/trg/ag32pending@sha256:ffa18a61fb94f776b22d16e36d107824984279bb1c7ec44dde5a71f0cd3bed0b'
ROOT=(
'68b27fc7ea2cf6b20aebd42a5134d67050632598ceac8205b446e2f68e3257cd',
'8e3143036401971d81a42ac071b03627602e5a9e4940aa58423d9cb3f4518b62',
'571f4c2ac5bcfbd628d0b85699b5537d70c90cd7a69eef280c5c5940b1292283')
NAMES=('trg31-controls','trg31-protected','trg31-system')
SCRIPTS={'start.sh':'16856f4a9bb9d9660761bc3ed4566f218ea59788518b34ee3321b2823e4c58e9',
 'attach.sh':'d9a4d33f834cdb32b74ce53ace5cbb69809bf2076b5bade68e9d666aa75a7a24',
 'drive.sh':'bc5baaebf49a8e28d9a75bb11b2aba24dff64da25e5ab500db4ca004bda64555'}
def encoded(o):
    return json.dumps(o,sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'

def history(d,prior,copies,snapshot,inspections):
    ra=d/'reassembled'
    num=prior[-2:]
    cl=ra/('close-c'+num)
    raw=read(ra/'capture.tgz',16*1024*1024)
    snap=read(cl/'snapshot.tar',350000)
    retired=prior==C06 and (cl/'retire.json').exists()
    obs=read(cl/('retire.json' if retired else 'inventory'+num+'.json'),65000)
    hs=tuple(archive.checked_digest(v,pair) for v,pair in zip((raw,snap,obs),(copies,snapshot,inspections)))
    if prior==C05:need(hs==ROOT,'unexpected C05 archive')
    files=unpack(raw)
    identify(files)
    anchors={k:files[k] for k in archive.BOUND}
    anchors.update({'transport.json':read(ra/'transport.json',131072),'retry.json':read(d/'retry.json',65536)})
    need(all(read(d/k,512000)==anchors[k] for k in ('inventory.json','settings.json')),'modified identity')
    snapfiles=archive.inspect(snap,anchors,hs[0])
    entry=load(anchors['retry.json'])
    need(entry['attempt']==prior and entry['scope']==RUN and
         entry['prefix_sha256']==sha(read(d/'prefix.json',50000)),'previous scope')
    if prior==C06:
        need(entry['revision']=='pending-once-v1' and entry['continuation_of']==C05 and
             (entry['prior_capture_sha256'],entry['prior_snapshot_sha256'],entry['inventory_sha256'])==ROOT,
             'C05 to C06 continuity')
    pod=load(files['target.json'])['metadata']['uid']
    if retired:
        archive.check_retire(obs,hs[0],pod)
        need(not (cl/('inventory'+num+'.json')).exists(),'contradictory retirement')
        inventory_hash=None
    else:
        proof=load(obs)
        probe=proof['probe']
        need(proof['archives_sha256']==hs[0] and proof['snapshot_manifest_sha256']==sha(snapfiles['SHA256SUMS'])
             and proof['retry_sha256']==sha(anchors['retry.json']) and proof['run']==RUN and proof['retry']==prior
             and proof['retirement']=='not-certified' and proof['pod']==pod and
             probe['first']==probe['second'] and probe['boot_verified'] is True and
             probe['retained_inventory_verified'] is True and probe['pins_removed'] is False
             and probe['first']['pins']['trg32']['pod_uid']==pod and probe['first']['pins']['trg32']['pod']['count']==6
             and load(files['inventory.json'])['boots'][0]==proof['boot'],
             'previous inventory inconclusive')
        inventory_hash=probe['first']['pins']['trg32']['pod']['inventory_sha256']
    access=read(cl/('access.txt' if retired else 'access-kept'+num+'.txt'),8000)
    need(b'verified withdrawal of named permissions' in access,'prior permissions')
    f=lambda k:load(files[k+'.json'])
    c,i=f('settings'),f('inventory')
    need(c['images']['agent']==entry['agent'] and
         f('journal')==load(snapfiles['journal.json']) and f('assessment')==load(snapfiles['assessment.json']),
         'previous control plane changed')
    j=f('journal')
    j=dict(uid=j['metadata']['uid'],rv=j['metadata']['resourceVersion'],data=j['data'])
    old=signed(j,c,i)
    need(old['State']=='REVOKED' and old['Action']=='quarantine' and
         (old['Generation']==162 if prior==C05 else old['Generation']>162),'no confirmed withdrawal')
    loc=[]
    for name in ('trg31-anchor','trg31-decision'):
        o=f(name);m=o['metadata']
        loc.append(dict(name=name,uid=m['uid'],rv=m['resourceVersion'],data=o['data']))
    need(loc[0]['data']['record']==j['data']['record'] and loc[1]['data']['generation']==str(old['Generation'])
         and loc[1]['data']['state']=='REVOKED' and loc[1]['data']['operational']=='applied','local not withdrawn')
    policies=[]
    for kind in ('np','cnp'):
        o=f(kind); m=o['metadata']
        need(f('trg31-anchor')['metadata']['annotations']['trg31.io/'+kind+'-uid']==m['uid'],'policy owner')
        policies.append(dict(uid=m['uid'],name=m['name'],spec=o['spec'],labels=m['labels'],owners=m['ownerReferences']))
    deps=[]
    for ns in NAMES:
        for x in load(snapfiles[ns+'.json']):
            if x['kind']=='Deployment':
                need(x['ns']==ns and x['labels']['trg32.io/pilot']==RUN and not x['deleted'],'owner')
                deps.append(dict(name=x['name'],ns=ns,uid=x['uid']))
    need(sorted(x['name'] for x in deps)==['client','controller','observer','source','target','webhook','witness']
         and next(x['uid']for x in deps if x['name']=='target')==i['workload_uid'],'previous deployments')
    ata=f('assessment')
    need(ata['metadata']['uid']==i['assessment_uid'] and ata['status']['trustState']=='REVOKED','prior ATA')
    pl=files['plan.json']
    need(pl==read(d/'log-drive'/'plan.json',65536) and f('plan')['run']==(RUN if prior==C05 else prior),'prior plan')
    probes={ns:load(read(d/'log-drive'/(ns+'.json'),4096))for ns in NAMES}
    need(all(re.fullmatch(UID,x['uid']) and x['rv'] for x in probes.values()),'prior projections')
    prior_pods=entry.get('prior_pods',[entry['prior_pod']])+[pod]
    need(len(prior_pods)==len(set(prior_pods)) and all(re.fullmatch(UID,x)for x in prior_pods),'pod history')
    basis=dict(journal=j,local=loc,policies=policies,deployments=deps,node=c['nodes'][0],probes=probes,
               plan=pl.decode().rstrip('\n'),ata=dict(uid=i['assessment_uid'],spec=ata['spec'],generation=ata['metadata']['generation']))
    ret=dict(scope=RUN,attempt=C06 if prior==C05 else C07,retry_of=None,continuation_of=prior,
             prior_pod=pod,prior_pods=prior_pods,prior_agent=entry['agent'],prior_generation=old['Generation'],
             prior_record_sha256=sha(j['data']['record'].encode()),previous_rv=j['rv'],journal_uid=j['uid'],
             prior_retry_sha256=sha(anchors['retry.json']),prior_pins='retired-new-uid' if retired else 'retained-not-certified',
             prior_inventory_hash=inventory_hash,
             prior_capture_sha256=hs[0],prior_snapshot_sha256=hs[1],inventory_sha256=hs[2],
             revision='pending-once-v1',reason='separate paired-node pending control')
    return c,i,basis,ret

def seed(a):
    d=a.prior.resolve(strict=True)
    prior=render.read(d/'retry.json')['attempt']
    need(prior in (C05,C06),'serial only')
    c,i,basis,ret=history(d,prior,a.capture,a.snapshot,a.inventory)
    image=c['images']['agent'].split('/')[0]+PENDING
    need(a.agent==image and (prior==C05 or c['images']['agent']==image),'unexpected agent')
    c['images']['agent']=ret['agent']=image
    if prior==C06:
        for name in ('nodes','node_uids','boots'):
            need(len(set(i[name]))==len(i[name])==2,'node identity')
            i[name]=i[name][::-1]
        c['nodes']=c['nodes'][::-1]
    docs=render.application(c,i)
    src=render.opening(c,[])
    rights=[x for k in ('10-access','15-journal','16-maintenance') for x in src[k]['items'] if x['kind'] in r.RIGHT]
    for x in docs['agent-template']['items']:
        ctr=x['spec']['containers'][0]
        v,=[m for m in ctr['volumeMounts'] if m['name']=='pins']
        need(v=={'name':'pins','mountPath':'/sys/fs/bpf','readOnly':False},'pin mount')
        v['mountPath']='/trg32-pins'
        e,=[z for z in ctr['env']if z['name']=='TRG32_RUN']
        need(e['value']==RUN,'run field')
        e['value']=ret['attempt']
    docs['10-rights']=render.batch(rights,RUN)
    need(docs['10-rights']==render.read(d/'10-rights.json'),'rights changed')
    out=a.dest
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    for k,obj in dict(settings=c,inventory=i,basis=basis,predecessor=ret,
                      **{k:docs[k]for k in ('10-rights','agent-template','30-guard','50-control','60-witness')}).items():
        render.write(out/(k+'.json'),obj)
    save(out/'check.sh',(HERE/'check.sh').read_bytes().replace(b'\r\n',b'\n'))
    print(ret['attempt'],'seeded',sha((out/'basis.json').read_bytes()))

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    mode=cli.add_subparsers(dest='operation',required=True)
    s=mode.add_parser('seed')
    s.add_argument('--agent',required=True)
    for name in ('prior','dest'):
        s.add_argument('--'+name,type=Path,required=True)
    for name in ('capture','snapshot','inventory'):
        s.add_argument('--'+name,nargs=2,required=True)
    b=mode.add_parser('bind')
    b.add_argument('--directory',type=Path,required=True)
    b.add_argument('--prefix',type=Path,required=True)
    args=cli.parse_args()
    if args.operation=='seed':seed(args)
    else:
        sys.path.insert(0,str(HERE))
        from activate import bind
        bind(args.directory,args.prefix)

if __name__=='__main__': main()
