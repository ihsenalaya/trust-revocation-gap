#!/bin/bash
set -euo pipefail
while read -r run;do
 [[ $run =~ ^trg32-rx-[ab][0-9]{3}[a-z]$ ]]
 for ns in trg31-controls trg31-system;do
  types=pods,roles,rolebindings,configmaps,serviceaccounts
  if [[ $ns == trg31-controls ]];then types=$types,deployments,artifacttrustassessments,networkpolicies;fi
  records=$(jq -c --arg ns "$ns" --arg run "$run" '[.[]|select(.ns==$ns and (.name|contains($run)))]' refs.json)
  live(){
   kubectl get "$types" -n "$ns" -l "trg32.io/revoke=$run" -o json
   if [[ $ns == trg31-controls ]];then kubectl get cm,networkpolicy -n "$ns" -l "trg31.io/target=$run" -o json;fi
  }
  result=$(live|jq -cse --argjson records "$records" --arg r "$run" '
   [.[]|.items[]|. as $o | if any($records[]; .uid==$o.metadata.uid and .kind==$o.kind and .name==$o.metadata.name) then . else error("unrecognized object") end
    |select((.metadata.ownerReferences//[])|length==0)
    | {apiVersion,kind,metadata:{name:.metadata.name,namespace:.metadata.namespace,uid:.metadata.uid}}]
    |{apiVersion:"v1",kind:"List",items:sort_by(if .kind=="Deployment" then 0 else 1 end)}')
  if [[ $(jq '.items|length' <<<"$result") != 0 ]];then kubectl delete -f - --wait=true --timeout=22s <<<"$result" >/dev/null;fi
  for t in {1..18};do if live|jq -es 'all(.[];.items|length==0)' >/dev/null;then break;fi;sleep 1;done
  live|jq -es 'all(.[];.items|length==0)' >/dev/null
 done
 echo "$run clean"
done < names.txt
