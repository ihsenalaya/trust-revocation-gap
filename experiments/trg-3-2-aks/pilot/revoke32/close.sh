#!/bin/bash
# Called only after saving the private archive. The references file is
# generated from the two API receipts. No selector-based deletion.
set -euo pipefail
run=$1
[[ $run =~ ^trg32-rv-[ab][0-9]{2}$ ]]
while read -r ns kind name uid;do
 [[ $name == "$run" || $name == "$run-agent" || $name == "$run-controller" || $name == "$run-witness" || $name == "$run-target" || $name == "$run-client" ]]
 case "$ns/$kind" in
 trg31-controls/Pod|trg31-system/Pod|trg31-system/ServiceAccount|trg31-system/Role|trg31-system/RoleBinding|trg31-system/ConfigMap) ;;
 *) exit 5;;
 esac
 j=$(kubectl -n "$ns" get "$kind" "$name" --ignore-not-found -o json)
 if [[ -n $j ]];then
 jq -e --arg r "$run" --arg u "$uid" '.metadata.uid==$u and .metadata.labels["trg32.io/revoke"]==$r and ((.metadata.ownerReferences//[])|length==0)' <<<"$j" >/dev/null
 kubectl -n "$ns" delete "$kind" "$name" --wait=true --timeout=12s >/dev/null
 fi
done < refs.txt
for s in trg31-system trg31-controls;do
 kinds=pods
 if [[ $s == trg31-system ]];then kinds=pods,role,rolebinding,cm,sa;fi
 kubectl -n "$s" get "$kinds" -l "trg32.io/revoke=$run" -o json |jq -e '.items|length==0' >/dev/null
done
echo "$run clean"
