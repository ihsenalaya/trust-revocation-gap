#!/bin/bash
# Read-only. No reads of the Secret API. Old journals, CNP/NP, ATA and deployments remain intact.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
stage=$1
[[ $stage == before || $stage == cold || $stage == active ]]
run=$(jq -er '.scope|select(.=="trg32-pilot-c-14" or .=="trg32-pilot-c-15")' basis.json)
suffix=-i${run##*-}
k(){ kubectl --request-timeout=16s "$@"; }
pro(){ k -n trg31-protected "$@"; }
sys(){ k -n trg31-system "$@"; }
check(){ echo "scope $stage $1" >&2; }
check identity
[[ $KUBE_SYSTEM_UID == "$(jq -er .cluster_uid basis.json)" && $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
for ns in system protected controls; do
 case $ns in protected) key=namespace;;*) key=$ns;;esac
 k get namespace "trg31-$ns" -o json | jq -e --arg key "$key" --slurpfile b basis.json '
 .metadata.uid==$b[0][$key+"_uid"] and .metadata.labels["trg32.io/pilot"]=="trg32-pilot-c-02" and
 .metadata.deletionTimestamp==null and .status.phase=="Active"' >/dev/null
done
check old_journals
for name in $(jq -er '.previous[].run' basis.json); do
 sys get cm "$name" -o json | jq -e --arg n "$name" --slurpfile b basis.json '
 .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[])==[] and (.binaryData//{})=={} and
 .metadata.labels["trg32.io/pilot"]==$n and .immutable!=true and (.data.record|fromjson|.State=="REVOKED") and
 {uid:.metadata.uid,rv:.metadata.resourceVersion,data}==($b[0].previous[]|select(.run==$n)|.journal)' >/dev/null
done
pro get cm $(jq -er '.previous[].local[].name' basis.json) -o json | jq -e --slurpfile b basis.json '
 ([.items[] |select(.metadata.deletionTimestamp==null and (.metadata.ownerReferences//[])==[] and (.binaryData//{})=={} and .immutable!=true)|
 {name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,data}]|sort_by(.name))==([$b[0].previous[].local[]]|sort_by(.name))' >/dev/null
check old_workloads
pro get deployment $(jq -er '.previous[].workload' basis.json) -o json |jq -e --slurpfile b basis.json '
 (.items|length)==($b[0].previous|length) and all(.items[];. as $o|
 .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[])==[] and .spec.replicas==0 and
 (.status.replicas//0)==0 and .status.observedGeneration==.metadata.generation and
 any($b[0].deployments[];.uid==$o.metadata.uid and .name==$o.metadata.name and
 .owner==$o.metadata.labels["trg32.io/pilot"] and .spec==$o.spec))' >/dev/null
pro get artifacttrustassessments.trust.trustgap.io $(jq -er '.previous[].assessment' basis.json) -o json |jq -e --slurpfile b basis.json '
 (.items|length)==($b[0].previous|length) and all(.items[];. as $o|
 .metadata.deletionTimestamp==null and .status.trustState=="REVOKED" and .status.observedGeneration==.metadata.generation and
 any($b[0].previous[];.ata.uid==$o.metadata.uid and .assessment==$o.metadata.name and
 .ata.generation==$o.metadata.generation and .ata.spec==$o.spec))' >/dev/null
check old_policies
for kind in networkpolicies.networking.k8s.io ciliumnetworkpolicies.cilium.io;do
 pro get "$kind" -o json |jq -e --slurpfile b basis.json '
 (.items|length)==($b[0].previous|length) and all(.items[];. as $o |.metadata.deletionTimestamp==null and
 any($b[0].previous[].policies[];.uid==$o.metadata.uid and .name==$o.metadata.name and
 .owners==$o.metadata.ownerReferences and .labels==$o.metadata.labels and .spec==$o.spec))' >/dev/null
if [[ $stage == active ]]; then continue; fi
done
if [[ $stage != active ]];then
 check idle
 for ns in trg31-system trg31-controls trg31-protected;do
   k -n "$ns" get pods -o json |jq -e '(.items|length)==0' >/dev/null
   if [[ $stage == before ]];then
     out=$(k -n "$ns" get cm "trg31-probes$suffix" --ignore-not-found -o name)
     [[ -z "$out" ]]
   fi
 done
fi
check current
if [[ $stage == before ]];then
 out=$(pro get cm "trg31-anchor$suffix" "trg31-decision$suffix" "trustgap-controlled-evidence$suffix" --ignore-not-found -o name)
 [[ -z "$out" ]]
 out=$(pro get deployment "target$suffix" --ignore-not-found -o name)
 [[ -z "$out" ]]
 out=$(pro get artifacttrustassessments.trust.trustgap.io "assessment$suffix" --ignore-not-found -o name)
 [[ -z "$out" ]]
 out=$(sys get cm "$run" --ignore-not-found -o name)
 [[ -z "$out" ]]
else
 pro get cm "trustgap-controlled-evidence$suffix" -o json |jq -e --slurpfile p prefix.json --arg run "$run" '
 .immutable==true and .metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null and
 (.metadata.ownerReferences//[])==[] and (.binaryData//{})=={} and {uid:.metadata.uid,rv:.metadata.resourceVersion,data}==$p[0].evidence and
 .data=={baseURL:"http://source.trg31-system.svc:8080",trustedPublicKeyB64:$p[0].settings.signer_public}' >/dev/null
fi
check ok

