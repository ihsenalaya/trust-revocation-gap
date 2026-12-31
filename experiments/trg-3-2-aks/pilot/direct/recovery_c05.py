"""C05 only. Preserve C04 pins and identity, signed prefix, and all prior controller and agent state."""
from pathlib import Path
import argparse
import json
import re
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import recovery as r
from recovery import verify,check,sha,RUN,RIGHT
import render
import pinfix
import recovery_c04 as c4
RETRY='trg32-pilot-c-05'


def checked_prefix(a,p,e,prior):
    raw=(a/'SHA256SUMS').read_bytes()
    present=set()
    for row in raw.decode().splitlines():
        h,path=row.split('  ')
        check(re.fullmatch(r'\./[a-zA-Z0-9._-]+',path) and path not in present,'archive entry')
        present.add(path)
        v=a/path
        check(v.is_file() and not v.is_symlink() and sha(v.read_bytes())==h,'failure archive')
    check({'./'+x for x in ('settings.json','inventory.json','journal.json','failure.json',
          'agent-created.jsonl','trg31-system.json','trg31-protected.json')}<=present,'missing evidence')
    c=render.read(a/'settings.json')
    i=render.read(a/'inventory.json')
    failure=render.read(a/'failure.json')
    check(c['run']==i['run']==p['run']==e['run']==failure['run']==RUN and
          c['backend']=='C' and c['placement']=='intra' and c['action']=='quarantine' and
          p['inventory']==i and p['kind']=='prefix-32-quiesced-v1' and failure['purpose']=='partial-failure-only',
          'campaign mismatch')
    probe=e['probe']
    snap=probe['first']
    pins=snap['pins']
    owned=pins['trg32']
    pod=owned['pod']
    check(e['archives_sha256']==sha(raw) and e['retirement']=='not-certified' and e['boot']==i['boots'][0] and
          e['purpose']=='read-only-inventory-after-sync-failure' and e['retry']==c4.RETRY and
          probe['version']=='trg32-readonly-inventory-v1' and probe['boot_verified'] is True and
          probe['empty_verified'] is False and probe['retained_inventory_verified'] is True and
          snap==probe['second'] and all(snap[k]['ro'] and snap[k]['secure'] for k in ('pins','gates','state')) and
          pins['fs']=='bpf' and pins['count']==1 and owned['count']==1 and owned['secure'] and
          owned['pod_uid']==e['pod'] and pod['secure'] and pod['count']==4 and
          pod['entries']==['trg31_counts','trg31_egress','trg31_ingress','trg31_lease'] and
          re.fullmatch('[0-9a-f]{64}',pod['inventory_sha256']) and
          snap['gates']['count']==0 and snap['state']['count']==1 and snap['state']['durable_candidate'],
          'unexpected C04 retained state')
    check((a/'status.json').is_file() and './status.json' in present,'missing status')
    status=render.read(a/'status.json')
    check(status['run']==RUN and status['stage']=='wait' and status['exit']!=0,'wrong interruption')
    oldretry=render.read(prior/'retry.json')
    check(oldretry['attempt']==c4.RETRY and oldretry['scope']==RUN and oldretry['retry_of']==r.RETRY and
          oldretry['agent']==c['images']['agent'] and oldretry['prior_pod']!=e['pod'] and
          oldretry['journal_uid']==i['journal_uid'] and render.read(prior/'settings.json')==c and
          render.read(prior/'inventory.json')==i and
          sha((prior/'prefix.json').read_bytes())==oldretry['prefix_sha256'],'C04 receipt mismatch')
    prev=render.read(prior/'prefix.json')
    before=verify(prev['journal'],c,i)
    check(oldretry['prior_generation']==before['Generation'] and
          oldretry['prior_record_sha256']==sha(prev['journal']['data']['record'].encode()) and
          oldretry['previous_rv']==prev['journal']['rv'],'C04 prefix mismatch')
    check('./agent.log' in present and 'stage=sync.acquire errno=1' in (a/'agent.log').read_text(),
          'prior error not confirmed')
    old=[json.loads(line) for line in (a/'agent-created.jsonl').read_text().splitlines()]
    check(len(old)==2 and all(r['target_uid']==e['pod'] for r in old) and
          {r['name'] for r in old}=={RUN+'-agent',RUN+'-retire'},'prior Pod')
    holder,=[x for x in old if x['name']==RUN+'-retire']
    check(e['retry_sha256']==sha((prior/'retry.json').read_bytes()) and e['hold']['uid']==holder['uid'] and
          e['hold']['read_only_cgroup_spec'] is True and e['hold']['host_path_bound_to_target'] is True and
          probe['programs_verified'] is False and probe['pins_removed'] is False and
          probe['cgroup_removed']==probe['links_detached']=='unknown','C04 holder identity or scope')
    first=render.read(a/'journal.json')
    oldrec=verify(dict(uid=first['metadata']['uid'],rv=first['metadata']['resourceVersion'],data=first['data']),c,i)
    rec=verify(p['journal'],c,i)
    check(oldrec['Generation']>before['Generation'] and oldrec['Binding']==before['Binding'] and
          oldrec['Version']>before['Version'] and [x['uid'] for x in prev['local']]==[x['uid'] for x in p['local']],
          'C04 high-water mark')
    check(oldrec['State']==rec['State']=='TRUSTED' and oldrec['Binding']==rec['Binding'] and
          (rec==oldrec or (rec['Generation']>oldrec['Generation'] and rec['Version']>oldrec['Version'])),
          'prior decision was not a monotone grant')
    anchor,public=p['local']
    check(anchor['name']=='trg31-anchor' and public['name']=='trg31-decision' and
          anchor['data']['record']==p['journal']['data']['record'] and
          public['data']['generation']==str(rec['Generation']) and public['data']['state']=='TRUSTED' and
          public['data']['operational']=='applied' and p['ata']['uid']==i['assessment_uid'] and
          p['ata']['status']['trustState']=='TRUSTED','local decision differs from journal')
    rows=render.read(a/'trg31-system.json')+render.read(a/'trg31-protected.json')
    for d in p['deployments']:
        match,=[x for x in rows if x['kind']=='Deployment' and x['name']==d['name']]
        check(match['uid']==d['uid'],'changed deployment')
    return c,i,rec



def prepare(a,prefix,inventory,agent,dest,prior):
    p=render.read(prefix)
    e=render.read(inventory)
    c,i,rec=checked_prefix(a,p,e,prior)
    old=c['images']['agent']
    check(agent.split('/')[0]==old.split('/')[0] and re.fullmatch(r'[a-z0-9]+\.azurecr\.io/trg/[a-z0-9-]+@sha256:[a-f0-9]{64}',agent)
          and all(agent.split('@')[-1]!=img.split('@')[-1] for img in c['images'].values()),'agent digest')
    c['images']['agent']=agent
    docs=render.application(c,i)
    src=render.opening(c,[])
    rights=[x for k in ('10-access','15-journal','16-maintenance') for x in src[k]['items'] if x['kind'] in RIGHT]
    for x in docs['agent-template']['items']:
        mounts=x['spec']['containers'][0]['volumeMounts']
        volume,=[m for m in mounts if m['name']=='pins']
        check(volume=={'name':'pins','mountPath':'/sys/fs/bpf','readOnly':False},'pin mount')
        volume['mountPath']='/trg32-pins'
    retry=dict(attempt=RETRY,retry_of=c4.RETRY,scope=RUN,prior_pod=e['pod'],prior_agent=old,agent=agent,
               revision='per-pod-program-pins-v1',reason='prior technical failure at sync.acquire',
               prior_pins='retained-not-certified',prior_inventory_hash=e['probe']['first']['pins']['trg32']['pod']['inventory_sha256'],
               prior_retry_sha256=sha((prior/'retry.json').read_bytes()),
               failure_manifest=e['archives_sha256'],prefix_sha256=sha(prefix.read_bytes()),
               prior_generation=rec['Generation'],prior_record_sha256=sha(p['journal']['data']['record'].encode()),
               inventory_sha256=sha(inventory.read_bytes()),journal_uid=i['journal_uid'],previous_rv=p['journal']['rv'])
    dest.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,obj in {'settings':c,'inventory':i,'retry':retry,'10-rights':render.batch(rights,RUN),
                     **{k:docs[k] for k in ('agent-template','30-guard','50-control','60-witness')}}.items():
        render.write(dest/(name+'.json'),obj)
    attach=(HERE.parent/'attach.sh').read_text()
    check(sha(attach.encode())=='df7a316653a12d81696e3d39efcc7fffc23d23cf6ebd107706873be54ea04510','attach drift')
    attach=pinfix.replace(attach,'any(.volumeMounts[];.name=="cg"',
        'any(.volumeMounts[];.name=="pins" and .mountPath=="/trg32-pins" and (.readOnly//false)==false) and\n any(.volumeMounts[];.name=="cg"')
    attach=c4.bind_cgroup(attach)
    attach=pinfix.replace(attach,'rs=$(jq -er', '''[[ $uid != "$(jq -er .prior_pod retry.json)" ]]
rs=$(jq -er''')
    for name,raw in {'attach.sh':attach.encode(),'start.sh':c4.start().encode(),'prefix.json':prefix.read_bytes(),
                     'recovery-check.sh':(HERE/'recovery-check.sh').read_bytes()}.items():
        (dest/name).write_bytes(raw)
    # Keep successful withdrawal commands separate from the acquisition bundle.
    (dest/'RETRY_SHA256SUMS').write_bytes(''.join(f'{sha(x.read_bytes())}  {x.name}\n' for x in sorted(dest.iterdir())).encode())

    # A successful C05 run retires only its own six pins. Existing C04 inventory stays untouched.
    for name,digest in [('close.sh','1721a0ec170c31a2b312e23b50e44f7ffb5a14f95cc21a3d7a5005d28dc77ef8'),
                        ('close-snapshot.sh','c84593c93e676a3c8954495c86e5db17c413244fd1a9d6a9c4832c6aa28c738b')]:
        text=(HERE/name).read_text()
        check(sha(text.encode())==digest,'unexpected close script')
        text=pinfix.replace(text,'.attempt=="trg32-pilot-c-04" and .retry_of=="trg32-pilot-c-03"',
              '.attempt=="trg32-pilot-c-05" and .retry_of=="trg32-pilot-c-04" and .prior_pins=="retained-not-certified"')
        (dest/name).write_bytes(text.replace('C04','C05').encode())


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for k in ('archive','prefix','inventory','dest','prior'):
        parser.add_argument('--'+k,type=Path,required=True)
    parser.add_argument('--agent',required=True)
    o=parser.parse_args()
    prepare(o.archive,o.prefix,o.inventory,o.agent,o.dest,o.prior)
