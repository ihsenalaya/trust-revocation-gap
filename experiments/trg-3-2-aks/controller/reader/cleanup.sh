#!/bin/bash
# Only the two terminal reader Pods. Never delete or change the journal.
set -euo pipefail
umask 077
bundle=$1
receipt=$2
ns=trg31-hc-a
sum=$(sha256sum "$receipt"|cut -d' ' -f1)
[[ $sum == "$COPY_A_SHA256" && $sum == "$COPY_B_SHA256" ]]
digest=$(sha256sum "$bundle"|cut -d' ' -f1)
run=$(jq -er .run "$bundle")
cm=$(jq -er .journal "$bundle")
[[ $run =~ ^trg32-read-[0-9][0-9]$ && $cm =~ ^p14-v32[a-z0-9-]{2,25}$ ]]
jq -e --arg sha "$digest" --arg run "$run" --slurpfile b "$bundle" '
 .schema=="trg32-reader-receipt/v1" and .bundle_sha256==$sha and .run==$run and
 $b[0].schema=="trg32-reader-pair/v1" and [$b[0].readers[].slot]==["first","second"] and
 (.created|length)>0 and (.created|length)<=2 and (.rows|length)==(.created|length) and
 (.created|map(.uid)|unique|length)==(.created|length)' "$receipt" >/dev/null
k(){ kubectl --request-timeout=8s -n "$ns" "$@"; }
scope(){
 [[ $(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}') == "$(jq -er .cluster "$bundle")" ]]
 [[ $(kubectl get namespace "$ns" -o jsonpath='{.metadata.uid}') == "$(jq -er .ns_uid "$bundle")" ]]
 k get configmap "$cm" -o json | jq -e --slurpfile b "$bundle" --arg ns "$ns" '
  $b[0] as $q | .metadata.uid==$q.journal_uid and .metadata.resourceVersion==$q.rv and
  .metadata.namespace==$ns and .metadata.name==$q.journal and .metadata.labels["trg32.io/p14"]==$q.journal and
  .metadata.deletionTimestamp==null and .data==$q.final' >/dev/null
}
scope
count=$(jq -er '.created|length' "$receipt")
for ((i=0;i<count;i++)); do
 role=$(jq -er --argjson i "$i" '.readers[$i].slot' "$bundle")
 name="$run-$role"
 uid=$(jq -er --argjson i "$i" --arg name "$name" '
  .created[$i] as $c | .rows[$i] |
  select(.name==$name and $c.name==$name and .uid==$c.uid and
   (.phase=="Succeeded" or .phase=="Failed"))|.uid' "$receipt")
 [[ $uid =~ ^[0-9a-f-]{36}$ ]]
 obj=$(k get pod "$name" --ignore-not-found -o json)
 if [[ -z $obj ]];then printf '%s absent\n' "$role"; continue; fi
 rv=$(jq -er --arg uid "$uid" --arg name "$name" --arg ns "$ns" --argjson i "$i" --arg slot "$role" \
  --slurpfile b "$bundle" --slurpfile r "$receipt" '
  $b[0] as $q | $r[0].rows[$i] as $row |
  select(.metadata.uid==$uid and .metadata.name==$name and .metadata.namespace==$ns and
  .metadata.labels["trg32.io/reader"]==$q.run and .metadata.labels["trg32.io/slot"]==$slot and
  (.metadata.ownerReferences//[]|length)==0 and .metadata.deletionTimestamp==null and
  .spec.nodeName==$q.readers[$i].node and .spec.nodeName==$row.worker and
  .status.phase==$row.phase and .status.containerStatuses[0].containerID==$row.runtime and
  (.spec.containers|length)==1 and .spec.containers[0].name=="reader" and
  .spec.containers[0].image==$q.image and .spec.volumes==$q.readers[$i].pod.spec.volumes and
  .spec.automountServiceAccountToken==false) | .metadata.resourceVersion|select(length>0)' <<<"$obj")
 jq -nc --arg uid "$uid" --arg rv "$rv" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid,resourceVersion:$rv}}' |
  kubectl delete --raw="/api/v1/namespaces/$ns/pods/$name" -f - >/dev/null
 for _ in {1..15};do
  current=$(k get pod "$name" -o name --ignore-not-found)
  [[ -n $current ]] || break
  sleep 1
 done
 [[ -z $current ]]
 scope
 printf '%s removed\n' "$role"
done
