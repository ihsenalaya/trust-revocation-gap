# Only the technical Deployments at rest. The two protected workloads are never patched here.
for pass in server none;do
 for name in client controller observer source webhook witness;do
  case $name in client|witness) space=trg31-controls;;*) space=trg31-system;;esac
  live=$(k -n "$space" get deployment "$name" -o json)
  patch=$(jq -ce --arg n "$name" --arg ns "$space" --slurpfile p prefix.json --slurpfile b basis.json '
   $p[0].deployed[$n] as $new|$b[0].base[$n] as $old|
   ($p[0].deployments[]|select(.name==$n)) as $r|select(.metadata.uid==$new.uid and $new.uid==$old.uid and $ns==$new.ns and .metadata.deletionTimestamp==null and
      .metadata.labels["trg32.io/pilot"]==$old.owner and (.metadata.ownerReferences//[])==[] and
      .spec.replicas==0 and (.status.replicas//0)==0 and .spec==$old.spec and
       .metadata.generation==$r.generation)|
   if .spec==$new.spec then [] else
    [{op:"test",path:"/metadata/uid",value:.metadata.uid},{op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
     {op:"test",path:"/spec",value:.spec},{op:"replace",path:"/spec/template",value:$new.spec.template},{op:"test",path:"/spec",value:$new.spec}] end' <<<"$live")
  if [[ $patch != '[]' ]];then live=$(k -n "$space" patch deployment "$name" --type=json -p "$patch" --dry-run="$pass" -o json);fi
  jq -ce --arg n "$name" --slurpfile p prefix.json '
     select(.metadata.uid==$p[0].deployed[$n].uid and .metadata.deletionTimestamp==null and
       .metadata.labels["trg32.io/pilot"]=="trg32-pilot-c-02" and .spec==$p[0].deployed[$n].spec)|
     {name:.metadata.name,uid:.metadata.uid,generation:.metadata.generation}' <<<"$live" > "$work/placed-$name.json"
 done
done
target=$(jq -er .own.target basis.json)
pro get deployment "$target" -o json|jq -ce --arg run "$run" --arg t "$target" --slurpfile p prefix.json '
 select(.metadata.uid==$p[0].inventory.workload_uid and .metadata.labels["trg32.io/pilot"]==$run and
  .metadata.deletionTimestamp==null and .spec==$p[0].deployed[$t].spec)|
 {name:.metadata.name,uid:.metadata.uid,generation:.metadata.generation}' > "$work/placed-$target.json"
jq -sce 'select(length==7)|{deployments:sort_by(.name)}' "$work"/placed-*.json > "$work/staged.json"
