# Freeze an immutable copy of the complete former journal before releasing its name.
# The rendering step verifies the two independent receipts before constructing this script.
juid=$(uidof "$sys" ConfigMap "$run")
[[ -n $juid ]] || { echo "NO_JOURNAL_CREATED"; exit 0; }
[[ $juid =~ ^[0-9a-f-]{36}$ ]]
saved="$run-seal-$juid"
ensure_absent(){
 local x
 x=$(k -n "$ns" get deploy target --ignore-not-found -o name);[[ -z $x ]]
 x=$(k -n "$ns" get artifacttrustassessments.trust.trustgap.io assessment --ignore-not-found -o name);[[ -z $x ]]
 x=$(k -n "$ns" get cm trg31-anchor trg31-decision trustgap-controlled-evidence "$run-scope" --ignore-not-found -o name);[[ -z $x ]]
 x=$(k -n "$sys" get pods "$run-control" "$run-source" --ignore-not-found -o name);[[ -z $x ]]
 x=$(k -n "$sys" get secrets "$run-control" "$run-source" --ignore-not-found -o name);[[ -z $x ]]
 for area in "$ns" "$sys";do
  x=$(k -n "$area" get rolebindings.rbac.authorization.k8s.io "$run-control" "$run-reader" --ignore-not-found -o name)
  [[ -z $x ]]
  k -n "$area" get pods -l "trg32.io/link=$run" -o json|jq -e '.items==[]' >/dev/null
 done
 k -n "$ns" get pods -l 'trg31.io/target=target' -o json|jq -e '.items==[]' >/dev/null
}
ensure_absent
journal(){
 k -n "$sys" get cm "$run" -o json|jq -cSe --arg id "$juid" --arg s "$sys" --arg n "$run" '
 select(.apiVersion=="v1" and .kind=="ConfigMap" and .metadata.uid==$id and .metadata.name==$n and .metadata.namespace==$s and
    .metadata.labels["trg32.io/link"]==$n and .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[])==[] and
    (.metadata.finalizers//[])==[] and .immutable!=true and (.binaryData//{})=={} and
    (.metadata.resourceVersion|test("^[A-Za-z0-9._-]+$")) and
    (.data=={"bootstrap":"trg32/v1"} or (.data|keys)==["record","signature"]))|
 {uid:.metadata.uid,rv:.metadata.resourceVersion,namespace:.metadata.namespace,name:.metadata.name,labels:.metadata.labels,data:.data}'
}
current=$(journal)
rv=$(jq -er .rv <<<"$current")
snapshot=$(jq -cSe --argjson j "$current" '
 {raw_sha256,manifest_sha256,run,phase,cluster,journal_namespace,namespace,scope,journal:$j}' "$ticket")
fetch(){
 k -n "$sys" get cm "$saved" -o json|jq -cSe --arg n "$saved" --arg r "$run" --arg u "$juid" --arg s "$sys" --arg v "$rv" --arg payload "$snapshot" '
 select(.apiVersion=="v1" and .kind=="ConfigMap" and .metadata.name==$n and .metadata.namespace==$s and
    .immutable==true and .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[])==[] and
    (.binaryData//{})=={} and .metadata.labels["trg32.io/sealed"]==$r and
    .metadata.annotations["trg32.io/origin-uid"]==$u and .metadata.annotations["trg32.io/origin-rv"]==$v and
    (.metadata.uid|test("^[a-f0-9-]{36}$")) and .metadata.uid!=$u and (.metadata.resourceVersion|length)>0 and
    .data=={"snapshot.json":$payload})|
 {archive_name:.metadata.name,archive_uid:.metadata.uid,archive_rv:.metadata.resourceVersion,snapshot:.data["snapshot.json"]}'
}
if [[ $operation == preserve ]];then
 exists=$(k -n "$sys" get cm "$saved" --ignore-not-found -o name)
 if [[ -z $exists ]];then
  jq -nc --arg n "$saved" --arg r "$run" --arg u "$juid" --arg s "$sys" --arg v "$rv" --arg payload "$snapshot" '
  {apiVersion:"v1",kind:"ConfigMap",immutable:true,metadata:{name:$n,namespace:$s,
    labels:{"trg32.io/sealed":$r},annotations:{"trg32.io/origin-uid":$u,"trg32.io/origin-rv":$v}},data:{"snapshot.json":$payload}}' |
     k -n "$sys" create -f - -o name >&2
 fi
 result=$(fetch)
 [[ "$(journal)" == "$current" ]]
 printf 'PRIVATE_JOURNAL_B64 '
 printf '%s\n' "$result" | base64 -w0
 printf '\n'
 exit 0
fi
[[ $operation == release && $expected =~ ^[a-f0-9]{64}$ ]]
fresh=$(fetch)
freshsha=$(printf '%s\n' "$fresh" | sha256sum | awk '{print $1}')
[[ $freshsha == "$expected" ]]
ensure_absent
[[ "$(fetch)" == "$fresh" && "$(journal)" == "$current" ]]
jq -nc --arg uid "$juid" --arg rv "$rv" '
 {apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid,resourceVersion:$rv}}' |
  k delete --raw="/api/v1/namespaces/$sys/configmaps/$run" -f - >/dev/null
gone=$(k -n "$sys" get cm "$run" --ignore-not-found -o name)
[[ -z $gone && "$(fetch)" == "$fresh" ]]
echo "Released old journal name, immutable archive preserved"
