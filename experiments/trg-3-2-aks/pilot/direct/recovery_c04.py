"""C04 only. Preserve C03 identity, signed prefix, and all prior controller and agent state."""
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
RETRY='trg32-pilot-c-04'


def checked_prefix(a,p,e,prior,cg):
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
    check(e['archives_sha256']==sha(raw) and e['retirement']=='not-certified' and e['boot']==i['boots'][0] and
          probe['empty_verified'] is True and probe['boot_verified'] is True and probe['first']==probe['second'] and
          probe['first']['pins']['fs']=='bpf' and e['retry']==r.RETRY and
          probe['first']['pins']['count']==1 and probe['first']['pins']['trg32']['count']==0 and
          probe['first']['pins']['trg32']['secure'] and probe['first']['gates']['count']==0 and
          probe['first']['state']['count']==1 and probe['first']['state']['durable_candidate'] and
          all(probe['first'][k]['ro'] and probe['first'][k]['secure'] for k in ('pins','gates','state')),
          'not an empty C03 gate and pin directory')
    check((a/'status.json').is_file() and './status.json' in present,'missing status')
    status=render.read(a/'status.json')
    check(status['run']==RUN and status['stage']=='wait' and status['exit']!=0,'wrong interruption')
    oldretry=render.read(prior/'retry.json')
    check(oldretry['attempt']==r.RETRY and oldretry['scope']==RUN and oldretry['retry_of']==RUN and
          oldretry['agent']==c['images']['agent'] and oldretry['prior_pod']!=e['pod'] and
          oldretry['journal_uid']==i['journal_uid'] and render.read(prior/'settings.json')==c and
          render.read(prior/'inventory.json')==i and
          sha((prior/'prefix.json').read_bytes())==oldretry['prefix_sha256'],'C03 receipt mismatch')
    prev=render.read(prior/'prefix.json')
    before=verify(prev['journal'],c,i)
    check(oldretry['prior_generation']==before['Generation'] and
          oldretry['prior_record_sha256']==sha(prev['journal']['data']['record'].encode()) and
          oldretry['previous_rv']==prev['journal']['rv'],'C03 prefix mismatch')
    g=cg['probe']
    check(cg['qualifies'] is False and cg['pod']==e['pod'] and cg['run']==RUN and cg['boot']==i['boots'][0] and
          cg['bound']['qos']=='BestEffort' and g['version']=='cg-readonly-v1' and g['boot_ok'] and g['fs']=='cgroup2' and
          g['ro'] and g['populated'] and g['inodes_distinct'] and g['starts_parent'] and g['target_slice'] and
          g['stage']=='done' and g['parent_steps']==3 and g['depth']==5,'unconfirmed diagnostic')
    old=[json.loads(line) for line in (a/'agent-created.jsonl').read_text().splitlines()]
    check(len(old)==2 and all(r['target_uid']==e['pod'] for r in old) and
          {r['name'] for r in old}=={RUN+'-agent',RUN+'-retire'},'prior Pod')
    first=render.read(a/'journal.json')
    oldrec=verify(dict(uid=first['metadata']['uid'],rv=first['metadata']['resourceVersion'],data=first['data']),c,i)
    rec=verify(p['journal'],c,i)
    check(oldrec['Generation']>before['Generation'] and oldrec['Binding']==before['Binding'] and
          oldrec['Version']>before['Version'] and [x['uid'] for x in prev['local']]==[x['uid'] for x in p['local']],
          'C03 high-water mark')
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



def start():
    src=r.start()
    src=pinfix.replace(src,'(.namespaceSelector==$aks or ($uid=="" and .namespaceSelector==$w.namespaceSelector))',
        '((.namespaceSelector|.matchExpressions|=sort_by(.key))==($aks|.matchExpressions|=sort_by(.key)))')
    src=pinfix.replace(src,'read_guard "${RESUME_GUARD_UID:-}" > "$work/guard.json"',
           '''for _ in {1..5}; do
 if read_guard "${RESUME_GUARD_UID:-}" > "$work/guard.json";then break;fi
 sleep 1
done
[[ -s $work/guard.json ]] || exit 4''')
    # read_guard in a conditional cannot rely on Bash errexit.
    src=pinfix.replace(src,'.["control-plane"]!="true")\' >/dev/null',
                            '.["control-plane"]!="true")\' >/dev/null || return 4')
    src=pinfix.replace(src,'stage=witness','''sys get pod "$run-agent" -o json |jq -e --slurpfile a "$work/agent-created.jsonl" '
 .metadata.uid==$a[0].uid and .status.qosClass=="BestEffort" and .status.containerStatuses[0].restartCount==0' >/dev/null
stage=witness''')
    return src


def bind_cgroup(attach):
    attach=pinfix.replace(attach,' BestEffort) qos=besteffort;;\n Burstable) qos=burstable;;\n Guaranteed) qos=\'\';;',
                      ' BestEffort) qos=besteffort;;')
    attach=pinfix.replace(attach,'(.spec.containers[0].env[]|select(.name=="TRG32_TARGET_POD_UID").value)=$uid',
       '''(.spec.containers[0].env[]|select(.name=="TRG32_TARGET_POD_UID").value)=$uid |
 (.spec.containers[0].env)+=[{name:"TRG32_TARGET_CGROUP",value:$path},
 {name:"TRG32_SELF_UID",valueFrom:{fieldRef:{apiVersion:"v1",fieldPath:"metadata.uid"}}}]''')
    attach=pinfix.replace(attach,'(.containers[0]|.image==$c[0].images.agent and .name==$role and',
       '''(.resources//{}|length)==0 and
 (.containers[0]|.image==$c[0].images.agent and .name==$role and
 ((.resources.requests//{})|length)==0 and ((.resources.limits//{})|length)==0 and
 ([.env[]|select(.name=="TRG32_TARGET_CGROUP").value]==[$path]) and
 ([.env[]|select(.name=="TRG32_SELF_UID").valueFrom]==[{fieldRef:{apiVersion:"v1",fieldPath:"metadata.uid"}}]) and''')
    return attach

def prepare(a,prefix,empty,agent,dest,prior,cg):
    p=render.read(prefix)
    e=render.read(empty)
    c,i,rec=checked_prefix(a,p,e,prior,render.read(cg))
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
    retry=dict(attempt=RETRY,retry_of=r.RETRY,scope=RUN,prior_pod=e['pod'],prior_agent=old,agent=agent,
               revision='private-best-effort-v1',reason='prior technical failure during init cgroup binding',
               prior_retry_sha256=sha((prior/'retry.json').read_bytes()),diagnostic_sha256=sha(cg.read_bytes()),
               failure_manifest=e['archives_sha256'],prefix_sha256=sha(prefix.read_bytes()),
               prior_generation=rec['Generation'],prior_record_sha256=sha(p['journal']['data']['record'].encode()),
               empty_sha256=sha(empty.read_bytes()),journal_uid=i['journal_uid'],previous_rv=p['journal']['rv'])
    dest.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,obj in {'settings':c,'inventory':i,'retry':retry,'10-rights':render.batch(rights,RUN),
                     **{k:docs[k] for k in ('agent-template','30-guard','50-control','60-witness')}}.items():
        render.write(dest/(name+'.json'),obj)
    attach=(HERE.parent/'attach.sh').read_text()
    check(sha(attach.encode())=='df7a316653a12d81696e3d39efcc7fffc23d23cf6ebd107706873be54ea04510','attach drift')
    attach=pinfix.replace(attach,'any(.volumeMounts[];.name=="cg"',
        'any(.volumeMounts[];.name=="pins" and .mountPath=="/trg32-pins" and (.readOnly//false)==false) and\n any(.volumeMounts[];.name=="cg"')
    attach=bind_cgroup(attach)
    for name,raw in {'attach.sh':attach.encode(),'start.sh':start().encode(),'prefix.json':prefix.read_bytes(),
                     'recovery-check.sh':(HERE/'recovery-check.sh').read_bytes()}.items():
        (dest/name).write_bytes(raw)
    (dest/'RETRY_SHA256SUMS').write_bytes(''.join(f'{sha(x.read_bytes())}  {x.name}\n' for x in sorted(dest.iterdir())).encode())


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for k in ('archive','prefix','empty','dest','prior','cg'):
        parser.add_argument('--'+k,type=Path,required=True)
    parser.add_argument('--agent',required=True)
    o=parser.parse_args()
    prepare(o.archive,o.prefix,o.empty,o.agent,o.dest,o.prior,o.cg)



