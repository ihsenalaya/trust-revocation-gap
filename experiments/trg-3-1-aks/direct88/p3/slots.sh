#!/bin/sh
# Mettre au repos et restaurer uniquement les charges synthétiques P5 entre séries.
# Usage : sh slots.sh check|park|restore images.json
set -eu
case "$1" in
  check) from=1; to=1;;
  park) from=1; to=0;;
  restore) from=0; to=1;;
  *) exit 64;;
esac
test "$(jq length "$2")" = 12
kubectl -n trg-q1 get pods -o json | jq -e 'all(.items[];
 .status.phase=="Succeeded" or .status.phase=="Failed" or
 all(.spec.volumes[]?; .persistentVolumeClaim.claimName!="q1-evidence"))' >/dev/null
pending=""
for n in trg31-hc-u trg31-hc-a; do
    deploy=$(kubectl -n "$n" get deployment -l trg.campaign/id=trg31-hc -o json)
    printf '%s' "$deploy" | jq -e --slurpfile ref "$2" --arg ns "$n" --argjson from "$from" --argjson to "$to" '
      (.items | length)==12 and ([.items[].metadata.name]|unique|length)==12 and
      all(.items[]; .spec.template.metadata.labels["trg.campaign/slot"] as $s |
        ($ref[0] | has($s)) and .metadata.name==("p5-"+$s) and .metadata.namespace==$ns and
        (.metadata.uid|test("^[0-9a-f-]{36}$")) and (.metadata.resourceVersion|test("^[0-9]+$")) and
        (.metadata.deletionTimestamp==null) and ((.metadata.ownerReferences//[])|length)==0 and
        .spec.selector.matchLabels=={"trg.campaign/id":"trg31-hc","trg.campaign/slot":$s} and
        .spec.template.metadata.labels==.spec.selector.matchLabels and
        (.spec.template.spec.containers|length)==1 and
        (.spec.template.spec.containers[0].image|endswith("@sha256:"+$ref[0][$s])) and
        (.spec.replicas==$from or .spec.replicas==$to))' >/dev/null || { echo "unexpected-deployment $n";exit 2; }
    entries=$(printf '%s' "$deploy"|jq -r --argjson to "$to" '.items[]|select(.spec.replicas!=$to)|[.metadata.namespace,.metadata.name,.metadata.uid,.metadata.resourceVersion]|@tsv')
    pending="$pending
$entries"
    echo "$n checked"
done
test "$1" != check || exit 0
printf '%s\n' "$pending"|while read -r ns name uid rv;do
    test -n "$ns" || continue
    body=$(jq -cn --arg uid "$uid" --arg rv "$rv" --argjson from "$from" --argjson to "$to" '[
       {op:"test",path:"/metadata/uid",value:$uid},
       {op:"test",path:"/metadata/resourceVersion",value:$rv},
       {op:"test",path:"/spec/replicas",value:$from},
       {op:"replace",path:"/spec/replicas",value:$to}]')
    kubectl -n "$ns" patch deployment "$name" --type=json -p "$body" -o name >/dev/null
done
for n in trg31-hc-u trg31-hc-a; do
   i=0
   until kubectl -n "$n" get pods -l trg.campaign/id=trg31-hc -o json |
     jq -e --argjson to "$to" '(.items|length)==(12*$to) and all(.items[]; .metadata.deletionTimestamp==null and .status.phase=="Running" and .status.containerStatuses[0].ready)' >/dev/null; do
     i=$((i+1));test "$i" -lt 50 || exit 3
     sleep 2
   done
   echo "$n replicas=$to verified"
done
