"""Convert a separately sealed, quiescent predecessor into one serial Pending activation."""
from pathlib import Path
import re
import sys
import json
from hashlib import sha256
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from resume import (read,save,encoded,sha,signed,render,r,need,load,C05,C06,C07,
                    NAMES,RUN,SCRIPTS,PENDING,DIRECT)

def one(text,old,new):
    need(text.count(old)==1,'ambiguous control edit')
    return text.replace(old,new)

def section(text,start,end,replace):
    need(text.count(start)==1 and text.count(end)==1 and text.index(start)<text.index(end),'control section')
    return text[:text.index(start)]+replace+'\n'+text[text.index(end):]

def checked(path,digest):
    src=read(path,120000).replace(b'\r\n',b'\n')
    need(sha(src)==digest,'upstream digest '+path.name)
    return src.decode()

def scripts(c05,attempt):
    s=checked(c05/'start.sh',SCRIPTS['start.sh'])
    s=one(s,'bash recovery-check.sh','bash check.sh')
    s=section(s,'activate(){','stage=rights',(HERE/'prepare.sh').read_text('utf8'))
    s=section(s,'patch=$(pro get deployment target -o json','stage=attach','activate target')
    # A server-side dry run does not persist the roles for their bindings.
    s=one(s,'''k create --dry-run=server -f 10-rights.json -o name >&2
k create -f 10-rights.json -o name >&2''','''jq -e '(.items|length)==20 and
  ([.items[]|select(.kind=="ClusterRole" or .kind=="Role")]|length)==10 and
  ([.items[]|select(.kind=="ClusterRoleBinding" or .kind=="RoleBinding")]|length)==10' 10-rights.json >/dev/null
for typ in Role RoleBinding;do
 group=$(jq -ce --arg k "$typ" '.items|=map(select(.kind==$k or .kind==("Cluster"+$k)))' 10-rights.json)
 k create --dry-run=server -f - -o name <<<"$group" >&2
 k create -f - -o name <<<"$group" >&2
done''')
    s=one(s,'k create -f 60-witness.json -o name >&2','activate client\nactivate witness\nactivate observer')
    s=one(s,'and .State=="TRUSTED" and (.Generation|tostring)', 'and .State=="TRUSTED" and .Version>($p[0].journal.data.record|fromjson|.Version) and .Issued!=($p[0].journal.data.record|fromjson|.Issued) and (.Generation|tostring)')
    s=one(s,'  pro get artifacttrustassessments.trust.trustgap.io assessment -o json | jq -e --slurpfile i "$inv"',
        '''  pro get artifacttrustassessments.trust.trustgap.io assessment -o json | jq -e --argjson d "$channel" --slurpfile i "$inv"''')
    s=one(s,'any(.status.conditions[];.type=="TRG31Applied" and .status=="True")',
        '''([.status.conditions[]|select(.type=="TRG31Applied" and .status=="True" and .message==("generation="+$d.data.generation+" operational=applied"))]|length)==1''')
    s=one(s,'stage=activate\nscope', '''stage=activate
for kind in networkpolicies.networking.k8s.io ciliumnetworkpolicies.cilium.io;do
 pro get "$kind" -o json |jq -e '(.items|length)==0' >/dev/null
done
scope''')
    attach=checked(c05/'attach.sh',SCRIPTS['attach.sh'])
    attach=one(attach,'rs=$(jq -er',
        '''jq -e --arg uid "$uid" '(.prior_pods|index($uid))==null' retry.json >/dev/null
rs=$(jq -er''')
    attach=one(attach,'(.env|map(select(.name=="TRG32_TARGET_POD_UID").value))==[$uid]',
                     '''([.env[]|select(.name=="TRG32_RUN").value]==["'''+attempt+'''"]) and
 ([.env[]|select(.name=="TRG32_TARGET_POD_UID").value]==[$uid])''')
    drive=checked(DIRECT/'drive.sh',SCRIPTS['drive.sh'])
    drive=one(drive,'spec:{run:$c[0].run,backend:"C"','spec:{run:"'+attempt+'",backend:"C"')
    drive=one(drive,'stage=distribute', '''stage=distribute
for ns in trg31-system trg31-controls trg31-protected;do
 k -n "$ns" get cm trg31-probes -o json |jq -e --slurpfile sig "hold-$ns.json" '
   .metadata.uid==$sig[0].uid and .metadata.resourceVersion==$sig[0].rv and .data=={"plan.json":"{}"}' >/dev/null
done''')
    drive=one(drive,'--arg run "$run" --arg plan "$plan"', '--arg run "$run" --arg plan "$plan" --slurpfile hold "hold-$ns.json"')
    drive=one(drive,'select(.metadata.labels["trg32.io/pilot"]==$run and .data==',
              'select(.metadata.uid==$hold[0].uid and .metadata.resourceVersion==$hold[0].rv and .metadata.labels["trg32.io/pilot"]==$run and .data==')
    return {'start.sh':s.encode(),'attach.sh':attach.encode(),'drive.sh':drive.encode()}

def bind(d,prefix):
    s,i,b,t=[render.read(d/(k+'.json'))for k in ('settings','inventory','basis','predecessor')]
    body=read(prefix,64000)
    p=load(body)
    prior=t['continuation_of']
    attempt=t['attempt']
    need((prior,attempt) in ((C05,C06),(C06,C07)) and t['revision']=='pending-once-v1'
         and s['images']['agent']==t['agent'] and t['agent'].endswith(PENDING),'wrong continuation')
    need(p['run']==s['run']==t['scope']==RUN and p['kind']=='prefix-32-quiesced-v1' and
         p['inventory']==i and p['journal']==b['journal'] and p['local']==b['local'] and
         p['ata']['uid']==i['assessment_uid'] and p['ata']['generation']==b['ata']['generation'] and
         p['ata']['status']['trustState']=='REVOKED' and p['ata']['status']['observedGeneration']==p['ata']['generation'] and
         p['probes']==[dict(ns=n,**b['probes'][n])for n in NAMES] and
         all(x['generation']>0 and x['rv']for x in p['deployments']) and
         [{k:x[k]for k in ('ns','uid','name')}for x in p['deployments']]==sorted(b['deployments'],key=lambda x:x['name']),
         'inconsistent precheck')
    record=signed(p['journal'],s,i)
    need(record['State']=='REVOKED' and record['Generation']==t['prior_generation'] and
         t['previous_rv']==p['journal']['rv'] and t['prior_record_sha256']==sha(p['journal']['data']['record'].encode()),
         'withdrawal mismatch')
    prev=d.parent/(prior+'-run')
    need(t['prior_retry_sha256']==sha(read(prev/'retry.json',65536)) and
         r.scope(render.read(prev/'settings.json'),render.read(prev/'inventory.json'))==r.scope(s,i),
         'signed scope changed')
    need(read(d/'check.sh',32768)==(HERE/'check.sh').read_bytes().replace(b'\r\n',b'\n'),'check changed')
    out=scripts(d.parent/(C05+'-run'),attempt)
    if prefix.resolve()!=(d/'prefix.json').resolve():
        save(d/'prefix.json',body)
    t['prefix_sha256']=sha(body)
    out['retry.json']=encoded(t)
    for k,data in out.items():save(d/k,data)
    names=['settings.json','inventory.json','prefix.json','basis.json','retry.json','check.sh','10-rights.json',
           '30-guard.json','50-control.json','60-witness.json','agent-template.json','attach.sh','start.sh']
    save(d/'RETRY_SHA256SUMS',''.join(f'{sha((d/k).read_bytes())}  {k}\n' for k in sorted(names)).encode())
    print('bound',attempt,'prefix',sha(body))
    print('activation',' '.join(names+['RETRY_SHA256SUMS']))
    print('drive','drive.sh settings.json inventory.json status.json agent-created.jsonl source.json target.json guard.json plan.py hold-trg31-controls.json hold-trg31-protected.json hold-trg31-system.json')
