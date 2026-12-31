#!/usr/bin/env bash
# Read exactly one fragment. Only validated JSON may reach stdout.
set -euo pipefail
set +x
umask 077
step=tools
trap 'rc=$?; if (( rc )); then echo "nv-fetch-$step" >&2; fi' EXIT
for cmd in jq kubectl;do command -v "$cmd" >/dev/null;done
step=request
i=$1
[[ $i =~ ^([0-9]|[12][0-9]|3[01])$ ]]
meta=$(jq -ce --argjson i "$i" '
  .parts[$i] as $p|
  select((.run|test("^nv32h-0[1-8]-[12]$")) and
   $p.kind=="trg32-private-tar" and $p.namespace=="trg31-hc-u" and
   ($p.uid|test("^[0-9a-f-]{36}$")) and
   ($p.sha256|test("^[0-9a-f]{64}$")) and
   $p.name==(.run+"-"+.key+"-archive-"+($i|tostring)) and
   (.key|test("^[a-z0-9][a-z0-9-]{2,40}$")) and
   $p.index==$i and $p.parts==(.parts|length) and $p.parts<=32)|
   {run,scope,part:$p}' parts.json)
name=$(jq -er .part.name <<<"$meta")
k(){ kubectl --request-timeout=12s "$@"; }
scope(){
  k get ns kube-system trg31-hc-a trg31-hc-u -o json |
    jq -e --argjson meta "$meta" '
      .items|length==3 and all(.[];.metadata.deletionTimestamp==null) and
      (map({key:.metadata.name,value:.metadata.uid})|from_entries)=={
        "kube-system":$meta.scope.cluster,"trg31-hc-a":$meta.scope.namespace,
        "trg31-hc-u":$meta.scope.journal_namespace}' >/dev/null
}
step=scope
scope
step=fragment
# Keep the raw payload on stdin, outside argv and the diagnostic stream.
fragment=$(k -n trg31-hc-u get cm "$name" -o json |
  jq -ce --argjson m "$meta" '
    $m.part as $p|.metadata as $o|
    select(.apiVersion=="v1" and .kind=="ConfigMap" and .immutable==true and
      $o.name==$p.name and $o.namespace==$p.namespace and $o.uid==$p.uid and
      $o.deletionTimestamp==null and ($o.resourceVersion|type=="string" and length>0) and
      $o.labels["trg32.io/link"]==$m.run and
      $o.annotations["trg32.io/archive-sha256"]==$p.sha256 and
      $o.annotations["trg32.io/part"]==($p.index|tostring) and
      $o.annotations["trg32.io/parts"]==($p.parts|tostring) and
      ((.binaryData//{})|length==0) and (.data|keys==["part"]) and
      (.data.part|type=="string" and length>0 and length<=320000) and
      (($p.index+1==$p.parts) or (.data.part|length==320000)))|
    {part:$p,rv:$o.resourceVersion,body:.data.part}')
step=scope_after
scope
step=output
printf '%s\n' "$fragment"
