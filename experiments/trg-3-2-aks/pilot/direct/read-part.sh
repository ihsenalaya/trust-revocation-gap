#!/bin/bash
# Single immutable fragment of a pinned private capture. Do not write stdout to a public log.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
[[ $# == 1 && $1 =~ ^([0-9]|[1-3][0-9])$ && $KUBE_SYSTEM_UID =~ ^[0-9a-f-]{36}$ ]]
index=$1
run=trg32-pilot-c-02
name=$run-archive-$index
jq -e --arg r "$run" --arg cl "$KUBE_SYSTEM_UID" '
 .run==$r and .cluster_uid==$cl and (.system_uid|test("^[0-9a-f-]{36}$")) and
 (.journal_uid|test("^[0-9a-f-]{36}$"))' inventory.json >/dev/null
jq -se --arg run "$run" --argjson index "$index" '
 length as $n | $n>=1 and $n<=40 and $index<$n and ([.[].uid]|unique|length)==$n and
 ([.[].sha256]|unique|length)==1 and ([.[].index]==[range(0;$n)]) and
 all(.[];.kind=="trg32-private-tgz" and .name==($run+"-archive-"+(.index|tostring)) and .namespace=="trg31-system"
 and .parts==$n and (.sha256|test("^[0-9a-f]{64}$")) and (.uid|test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")))' parts.jsonl >/dev/null
k(){ kubectl --request-timeout=16s "$@"; }
[[ $(k get namespace kube-system -o jsonpath='{.metadata.uid}') == "$KUBE_SYSTEM_UID" ]]
k get namespace trg31-system -o json|jq -e --slurpfile i inventory.json --arg r "$run" '
 .metadata.uid==$i[0].system_uid and .metadata.labels["trg32.io/pilot"]==$r and .metadata.deletionTimestamp==null' >/dev/null
k -n trg31-system get configmap "$run" -o json|jq -e --slurpfile i inventory.json '
 .metadata.uid==$i[0].journal_uid and .metadata.deletionTimestamp==null' >/dev/null
k -n trg31-system get configmap "$name" -o json|jq -er --slurpfile records parts.jsonl --arg r "$run" --argjson i "$index" '
 $records[$i] as $entry |
 select(.kind=="ConfigMap" and .metadata.name==$entry.name and .metadata.uid==$entry.uid and
 .metadata.namespace==$entry.namespace and .metadata.labels["trg32.io/pilot"]==$r and
 .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[]|length)==0 and .immutable==true and
 .metadata.annotations["trg32.io/archive-sha256"]==$entry.sha256 and
 .metadata.annotations["trg32.io/part"]==($i|tostring) and .metadata.annotations["trg32.io/parts"]==($entry.parts|tostring) and
 (.data|keys)==["part"] and (.binaryData//{}|length)==0) |
 .data.part|select(type=="string" and length>0 and length<=320000 and (length%4)==0 and
 (if $i+1<$entry.parts then length==320000 and (contains("=")|not) else true end) and
 (test("[^a-zA-Z0-9+/=]")|not))'

