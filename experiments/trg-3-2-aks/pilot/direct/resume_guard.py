"""C03 only. Resume at the existing guard, with no writes until owner rejection."""
import argparse
from pathlib import Path
import re
import sys
import json

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import recovery as r
from pinfix import replace

VERIFY=r'''stage=recovery
[[ $prior == validatingwebhookconfiguration.admissionregistration.k8s.io/trg31-guard || $prior == validatingwebhookconfiguration/trg31-guard ]]
[[ $RESUME_GUARD_UID =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ && $RESUME_GUARD_RV =~ ^[a-zA-Z0-9_.:-]{1,128}$ ]]
manifest=$(sha256sum prefix.json); manifest=${manifest%% *}
[[ $manifest == "$PREFIX_A_SHA256" && $manifest == "$PREFIX_B_SHA256" ]]
sha256sum --quiet -c RETRY_SHA256SUMS
sha256sum --quiet -c RESUME_SHA256SUMS
cp retry.json "$work/"
cp interruption.json "$work/"
stage="prefix"
prefix_check(){
 sys get configmap "$run" -o json|jq -e --slurpfile p prefix.json '
 .metadata.uid==$p[0].journal.uid and .metadata.resourceVersion==$p[0].journal.rv and .data==$p[0].journal.data and
 .metadata.deletionTimestamp==null' >/dev/null
 pro get cm trg31-anchor trg31-decision -o json|jq -e --slurpfile p prefix.json '
 all(.items[];.metadata.deletionTimestamp==null) and
 (([.items[]|{name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,data}]|sort_by(.name))==$p[0].local)' >/dev/null
 pro get artifacttrustassessments.trust.trustgap.io assessment -o json|jq -e --slurpfile p prefix.json '
 .metadata.deletionTimestamp==null and
 ({uid:.metadata.uid,rv:.metadata.resourceVersion,generation:.metadata.generation,status}==$p[0].ata)' >/dev/null
}
prefix_check
stage="identities"
for n in trg31-system trg31-controls trg31-protected;do
 k -n "$n" get cm trg31-probes -o json|jq -e --arg run "$run" '
 .metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null and .data=={"plan.json":"{}"}' >/dev/null
 if [[ $n == trg31-system ]];then
  sys get pods -o json |jq -e --slurpfile x interruption.json '
   ([.items[].metadata.uid]|sort)==([$x[0].source.uid,$x[0].webhook.uid]|sort)' >/dev/null
 else
  k -n "$n" get pods -o json |jq -e '(.items|length)==0' >/dev/null
 fi
done
for n in trg31-system trg31-protected;do
 k -n "$n" get deployments -o json|jq -e --arg run "$run" --arg ns "$n" --slurpfile p prefix.json --slurpfile c "$cfg" '
 ([.items[].metadata.name]|sort)==(if $ns=="trg31-system" then ["controller","source","webhook"] else ["target"] end) and
 all(.items[]; .metadata.name as $name | ($p[0].deployments[]|select(.name==$name)) as $d |
 (.metadata.uid==$d.uid and .metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null and
 (.metadata.ownerReferences//[]|length)==0 and
 (.spec.template.spec.containers|length)==1 and
 .spec.template.spec.containers[0].image==$c[0].images[if $name=="target" then "probe" else $name end] and
 (if $name=="source" or $name=="webhook" then .metadata.generation==($d.generation+1) and .spec.replicas==1
  else .metadata.generation==$d.generation and .spec.replicas==0 and (.status.replicas//0)==0 end)))' >/dev/null
done
stage="rights"
k get -f 10-rights.json -o json|jq -ce --arg r "$run" --slurpfile wanted 10-rights.json '
 def norm: {kind,name:.metadata.name,ns:.metadata.namespace,rules,roleRef,subjects};
 select(all(.items[];.metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null and
 (.metadata.uid|length)>0 and (.metadata.ownerReferences//[]|length)==0) and
 ([.items[]|norm]|sort_by(.kind,.name,.ns))==([$wanted[0].items[]|norm]|sort_by(.kind,.name,.ns)))|
 [.items[]|{kind,name:.metadata.name,ns:.metadata.namespace,uid:.metadata.uid,rv:.metadata.resourceVersion}]' > "$work/rights.json"
'''


def script(src):
    r.check(src==r.start(),'unexpected recovery launcher')
    a=src.index('stage=recovery\n')
    b=src.index('activate(){',a)
    end=src.index('stage=rights\n',b)
    after=src.index('pro get deployment target -o json',end)
    src=src[:a]+VERIFY+src[b:end]+src[after:]
    a=src.index('if [[ -z ${RESUME_GUARD_UID:-} ]];then')
    b=src.index('read_guard(){',a)
    src=src[:a]+'''for role in source webhook;do
 jq -e --slurpfile prev interruption.json --arg role "$role" '.==$prev[0][$role]' "$work/$role.json" >/dev/null
done
prefix_check
'''+src[b:]
    src=replace(src,'--arg uid "$expected"','--arg uid "$expected" --arg rv "$RESUME_GUARD_RV"')
    src=replace(src,'($uid=="" or .metadata.uid==$uid)','(.metadata.uid==$uid and .metadata.resourceVersion==$rv)')
    src=replace(src,'(.namespaceSelector==$aks or ($uid=="" and .namespaceSelector==$w.namespaceSelector))',
       '((.namespaceSelector|.matchExpressions|=sort_by(.key))==($aks|.matchExpressions|=sort_by(.key)))')
    src=replace(src,'and .matchConditions==null and (.objectSelector==null or .objectSelector=={})',
                    'and .matchPolicy==$w.matchPolicy and .timeoutSeconds==$w.timeoutSeconds and .matchConditions==null and (.objectSelector==null or .objectSelector=={})')
    src=replace(src,'stage=controller\nsame_guard','stage=controller\nsame_guard\nprefix_check')
    return src


def prepare(folder,first,dest):
    old=folder/'RETRY_SHA256SUMS'
    inputs={}
    for line in old.read_text().splitlines():
        h,name=line.split('  ')
        r.check(re.fullmatch('[a-zA-Z0-9_.-]+',name) and name not in inputs and not (folder/name).is_symlink(),'input name')
        raw=(folder/name).read_bytes()
        r.check(r.sha(raw)==h,'retry manifest drift')
        inputs[name]=raw
    r.check(set(inputs)=={'settings.json','inventory.json','retry.json','prefix.json','agent-template.json',
            '30-guard.json','50-control.json','60-witness.json','10-rights.json','attach.sh','start.sh','recovery-check.sh'},'retry set')
    meta=r.render.read(first/'status.json')
    r.check(meta==dict(run=r.RUN,stage='guard',exit=4) and not (first/'guard.json').read_bytes() and
            not any((first/x).exists() for x in ('agent-created.jsonl','challenge.log','commit.json')),'not the guard stop')
    retry=r.render.read(folder/'retry.json')
    r.check(retry==r.render.read(first/'retry.json') and retry['scope']==r.RUN and retry['attempt']==r.RETRY and
            retry['prefix_sha256']==r.sha(inputs['prefix.json']) and r.render.read(first/'precheck.json')==
            r.render.read(folder/'prefix.json'),'changed scope')
    r.check(r.render.read(first/'target0.json')['metadata']['uid']==r.render.read(folder/'inventory.json')['workload_uid'],'target')
    data=dict(first=meta,retry_manifest_sha256=r.sha(old.read_bytes()))
    for role in ('webhook','source'):
        data[role]=r.render.read(first/(role+'.json'))
        r.check(re.fullmatch(r.render.UID,data[role]['uid']) and data[role]['name'].startswith(role+'-'),'service')
    dest.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,value in inputs.items():
        (dest/name).write_bytes(value)
    (dest/old.name).write_bytes(old.read_bytes())
    r.render.write(dest/'interruption.json',data)
    (dest/'resume.sh').write_bytes(script(inputs['start.sh'].decode()).encode())
    (dest/'RESUME_SHA256SUMS').write_bytes(''.join(f'{r.sha((dest/f).read_bytes())}  {f}\n'
        for f in ('RETRY_SHA256SUMS','resume.sh','interruption.json')).encode())


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for k in ('dir','interrupted','dest'):
        parser.add_argument('--'+k,type=Path,required=True)
    arg=parser.parse_args()
    prepare(arg.dir,arg.interrupted,arg.dest)

