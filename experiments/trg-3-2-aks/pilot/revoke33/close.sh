#!/bin/bash
set -euo pipefail
# Fast path for batches of completed, standalone probe Pods only.
if [[ $(wc -l < names.txt) -gt 1 ]];then
 jq -e 'length>0 and all(.[];.kind=="Pod" or .kind=="RoleBinding" or .kind=="Role" or .kind=="ServiceAccount" or .kind=="ConfigMap")' refs.json >/dev/null
 while read -r run;do
   [[ $run =~ ^trg32-rx-[ab](0[1-9]|10)[12][a-z]$ ]]
   jq -e --arg r "$run" '[.[]|select(.name|startswith($r))]| length==13' refs.json >/dev/null
 done < names.txt
 dir=$(mktemp -d)
 sel="trg32.io/revoke in ($(awk '{printf "%s%s",NR==1?"":",",$0}' names.txt))"
 for ns in trg31-controls trg31-system;do
   live_batch(){ kubectl get pods,roles,rolebindings,configmaps,serviceaccounts -n "$ns" -l "$sel" -o json; }
   live_batch|jq -ce --slurpfile ref refs.json '
    [.items[]|. as $o
     |if (.metadata.ownerReferences//[] | length)>0 or (.kind=="Pod" and .status.phase!="Succeeded") then error("active or owned") else . end
     |if any($ref[0][];.name==$o.metadata.name and .ns==$o.metadata.namespace and .uid==$o.metadata.uid and .kind==$o.kind)
      then {apiVersion,kind,metadata:{name:.metadata.name,namespace:.metadata.namespace,uid:.metadata.uid}}
      else error("unrecognized object") end]
    | {apiVersion:"v1",kind:"List",items:.}' > "$dir/verified-$ns.json"
   if [[ $(jq '.items|length' "$dir/verified-$ns.json") != 0 ]];then kubectl delete -f "$dir/verified-$ns.json" --timeout=45s --wait=true >/dev/null;fi
   live_batch|jq -e '.items|length==0' >/dev/null
 done
 while read -r run;do echo "$run clean";done < names.txt
 exit 0
fi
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
