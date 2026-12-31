"""C03 technical retry on C02's original journal. No writes to the original input directory."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE.parent),str(HERE)]
import render
import pinfix

RUN='trg32-pilot-c-02'
RETRY='trg32-pilot-c-03'
sha=lambda raw:hashlib.sha256(raw).hexdigest()
rawjson=lambda x:json.dumps(x,separators=(',',':'),ensure_ascii=True)
RIGHT={'Role','RoleBinding','ClusterRole','ClusterRoleBinding'}


def check(condition,msg):
    if not condition: raise ValueError(msg)


def scope(c,i):
    # fence32.Config field order is part of the signed wire format.
    config=dict(ClusterUID=i['cluster_uid'],NamespaceUID=i['namespace_uid'],Namespace='trg31-protected',
                Workload='target',Image=c['images']['probe'],Backend='C',JournalNamespace='trg31-system',
                JournalName=c['run'],JournalUID=i['journal_uid'],PublicKeyB64=c['decision_public'],
                SourceKeyB64=c['signer_public'])
    return sha(('TRG32/scope/v1\n'+rawjson(config)).encode())


def verify(j,c,i):
    check(j['uid']==i['journal_uid'] and j['rv'] and set(j['data'])=={'record','signature'},'journal identity')
    raw=j['data']['record']
    key=Ed25519PublicKey.from_public_bytes(base64.b64decode(c['decision_public'],validate=True))
    key.verify(base64.b64decode(j['data']['signature'],validate=True),
               ('TRG32/decision/v1\n'+scope(c,i)+'\n'+raw).encode())
    r=json.loads(raw,object_pairs_hook=render.unique)
    b=r['Binding']
    check(b['Backend']=='C' and b['Image']==c['images']['probe'] and b['AssessmentUID']==i['assessment_uid']
          and b['WorkloadUID']==i['workload_uid'] and r['KeyPin']==sha(rawjson(c['signer_public']).encode())
          and r['Generation']>0 and r['Version']>0,'wrong binding')
    return r


def checked_prefix(a,p,e):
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
          probe['first']['pins']['fs']=='bpf' and all(probe['first'][k]['count']==0 and
          probe['first'][k]['ro'] and probe['first'][k]['secure'] for k in ('pins','gates','state')),
          'not an empty startup')
    old=[json.loads(line) for line in (a/'agent-created.jsonl').read_text().splitlines()]
    check(len(old)==2 and all(r['target_uid']==e['pod'] for r in old) and
          {r['name'] for r in old}=={RUN+'-agent',RUN+'-retire'},'initial Pod')
    first=render.read(a/'journal.json')
    oldrec=verify(dict(uid=first['metadata']['uid'],rv=first['metadata']['resourceVersion'],data=first['data']),c,i)
    rec=verify(p['journal'],c,i)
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


RESTORE=r'''stage=recovery
[[ -z $prior && -z ${RESUME_GUARD_UID:-} ]]
manifest=$(sha256sum prefix.json); manifest=${manifest%% *}
[[ $manifest == "$PREFIX_A_SHA256" && $manifest == "$PREFIX_B_SHA256" ]]
sha256sum --quiet -c RETRY_SHA256SUMS
bash recovery-check.sh > "$work/precheck.json"
jq -e --slurpfile p prefix.json '.==$p[0]' "$work/precheck.json" >/dev/null
cp retry.json "$work/"
activate(){
 local role=$1 patch
 patch=$(sys get deployment "$role" -o json|jq -ce --arg role "$role" --arg run "$run" --slurpfile x prefix.json --slurpfile c "$cfg" '
 . as $obj|($x[0].deployments[]|select(.name==$role)) as $p|
 select(.metadata.uid==$p.uid and .metadata.generation==$p.generation and .metadata.deletionTimestamp==null and
 .metadata.labels["trg32.io/pilot"]==$run and .spec.replicas==0 and (.status.replicas//0)==0 and
 (.spec.template.spec.containers|length)==1 and .spec.template.spec.containers[0].image==$c[0].images[$role] and
 .spec.template.spec.nodeSelector["kubernetes.io/hostname"]==$c[0].nodes[0])|
 [{op:"test",path:"/metadata/uid",value:.metadata.uid},{op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
 {op:"test",path:"/spec/replicas",value:0},{op:"replace",path:"/spec/replicas",value:1}]')
 sys patch deployment "$role" --type=json -p "$patch" -o name >&2
}
stage=rights
k create --dry-run=server -f 10-rights.json -o name >&2
k create -f 10-rights.json -o name >&2
stage=services
activate webhook
activate source
'''


def start():
    src=(HERE/'start.sh').read_text()
    check(sha(src.encode())=='e19a06d7907de4d8cce99ffc403413edf9300a70e6264de6b21c7fef960288bb','start drift')
    a=src.index('if [[ -n ${RESUME_GUARD_UID:-} ]];then')
    b=src.index('pro get deployment target -o json',a)
    src=src[:a]+RESTORE+src[b:]
    a=src.index('stage="source-grant"') if 'stage="source-grant"' in src else src.index('stage=source-grant')
    b=src.index('state=waiting',a)
    src=src[:a]+r'''stage=controller
same_guard
sys get cm "$run" -o json|jq -e --slurpfile p prefix.json '
 .metadata.uid==$p[0].journal.uid and .metadata.resourceVersion==$p[0].journal.rv and .data==$p[0].journal.data' >/dev/null
activate controller
kubectl -n trg31-system rollout status deployment/controller --timeout=40s >&2
stage="source-grant"
same_guard
source=$(jq -er .name "$work/source.json")
[[ $(sys get pod "$source" -o jsonpath='{.metadata.uid}') == "$(jq -er .uid "$work/source.json")" ]]
sys exec "$source" -c source -- /admission32 issue trusted >&2
'''+src[b:]
    src=pinfix.replace(src,'if jq -e --argjson d "$channel"', 'if jq -e --slurpfile p prefix.json --argjson d "$channel"')
    src=pinfix.replace(src,'(.data.record|fromjson|.State=="TRUSTED" and (.Generation|tostring)==$d.data.generation',
       '(.data.record|fromjson|.Generation>($p[0].journal.data.record|fromjson|.Generation) and .State=="TRUSTED" and (.Generation|tostring)==$d.data.generation')
    src=pinfix.replace(src,'.metadata.uid==$owners[0].target_uid and',
        '.metadata.uid!=$prior_target and .metadata.uid==$owners[0].target_uid and')
    src=pinfix.replace(src,'--slurpfile owners "$work/agent-created.jsonl"',
        '--arg prior_target "$(jq -er .prior_pod retry.json)" --slurpfile owners "$work/agent-created.jsonl"')
    return src


def prepare(a,prefix,empty,agent,dest):
    p=render.read(prefix)
    e=render.read(empty)
    c,i,rec=checked_prefix(a,p,e)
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
    retry=dict(attempt=RETRY,retry_of=RUN,scope=RUN,prior_pod=e['pod'],prior_agent=old,agent=agent,
               revision='private-mount-v1',reason='prior technical failure before initialization',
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
    for name,raw in {'attach.sh':attach.encode(),'start.sh':start().encode(),'prefix.json':prefix.read_bytes(),
                     'recovery-check.sh':(HERE/'recovery-check.sh').read_bytes()}.items():
        (dest/name).write_bytes(raw)
    (dest/'RETRY_SHA256SUMS').write_bytes(''.join(f'{sha(x.read_bytes())}  {x.name}\n' for x in sorted(dest.iterdir())).encode())


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for k in ('archive','prefix','empty','dest'):
        parser.add_argument('--'+k,type=Path,required=True)
    parser.add_argument('--agent',required=True)
    o=parser.parse_args()
    prepare(o.archive,o.prefix,o.empty,o.agent,o.dest)

