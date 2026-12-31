# Sourced only inside the start.sh error trap after re-reading the sealed prefix.
stage=hold
for space in trg31-system trg31-controls trg31-protected; do
 patch=$(k -n "$space" get cm trg31-probes -o json |jq -ce --arg space "$space" --arg run "$run" --slurpfile b basis.json '
   $b[0].probes[$space] as $prior|
   select(.metadata.uid==$prior.uid and .metadata.resourceVersion==$prior.rv and .metadata.labels["trg32.io/pilot"]==$run and
     .metadata.deletionTimestamp==null and .data=={"plan.json":$b[0].plan} and .immutable!=true)|
   [{op:"test",path:"/metadata/uid",value:.metadata.uid},{op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
   {op:"test",path:"/data/plan.json",value:$b[0].plan},{op:"replace",path:"/data/plan.json",value:"{}"}]')
 k -n "$space" patch cm trg31-probes --type=json -p "$patch" -o json |jq -ce --arg n "$space" --slurpfile b basis.json '
   select(.metadata.uid==$b[0].probes[$n].uid and .metadata.resourceVersion!=$b[0].probes[$n].rv and .data=={"plan.json":"{}"})|
   {ns:$n,uid:.metadata.uid,rv:.metadata.resourceVersion}' > "$work/hold-$space.json"
done
stage=placement
while read -r space name; do
 case "$space/$name" in
  trg31-system/controller|trg31-system/source|trg31-system/webhook|trg31-system/observer|trg31-protected/target|trg31-controls/client|trg31-controls/witness) ;;
  *) exit 3;;
 esac
 live=$(k -n "$space" get deployment "$name" -o json)
 patch=$(jq -ce --arg space "$space" --arg name "$name" --arg n "$node" --arg run "$run" --slurpfile b basis.json --slurpfile p prefix.json '
   ($p[0].deployments[]|select(.ns==$space and .name==$name)) as $v |
   select(.metadata.uid==$v.uid and .metadata.resourceVersion==$v.rv and .metadata.generation==$v.generation and
     .metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null and .spec.replicas==0 and
     (.status.replicas//0)==0 and .spec.template.spec.nodeSelector["kubernetes.io/hostname"]==$b[0].node) |
   if $b[0].node==$n then [] else
   [{op:"test",path:"/metadata/uid",value:.metadata.uid},{op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
    {op:"test",path:"/spec/replicas",value:0},
    {op:"test",path:"/spec/template/spec/nodeSelector/kubernetes.io~1hostname",value:$b[0].node},
    {op:"replace",path:"/spec/template/spec/nodeSelector/kubernetes.io~1hostname",value:$n}] end' <<<"$live")
 if [[ $patch != '[]' ]]; then
   live=$(k -n "$space" patch deployment "$name" --type=json -p "$patch" -o json)
 fi
 jq -ce --arg space "$space" --arg name "$name" --arg n "$node" --slurpfile b basis.json --slurpfile p prefix.json '
   ($p[0].deployments[]|select(.ns==$space and .name==$name)) as $v |
   select(.metadata.uid==$v.uid and .metadata.generation==($v.generation+(if $b[0].node==$n then 0 else 1 end))
     and .spec.replicas==0 and .spec.template.spec.nodeSelector["kubernetes.io/hostname"]==$n)|
   {ns:$space,name:$name,uid:.metadata.uid,generation:.metadata.generation,rv:.metadata.resourceVersion}' <<<"$live" > "$work/placed-$name.json"
done < <(jq -r '.deployments[]|[.ns,.name]|@tsv' prefix.json)
jq -sce 'select(length==7)|{deployments:sort_by(.name)}' "$work"/placed-*.json > "$work/staged.json"
activate(){
 local role=$1 patch space
 case "$role" in
  source|controller|webhook|observer) space=trg31-system;;
  witness|client) space=trg31-controls;;
  target) space=trg31-protected;;
  *) return 3;;
 esac
 patch=$(k -n "$space" get deployment "$role" -o json|jq -ce --arg role "$role" --arg run "$run" --arg node "$node" --slurpfile x "$work/staged.json" --slurpfile c "$cfg" '
 ($x[0].deployments[]|select(.name==$role)) as $p|
 select(.metadata.uid==$p.uid and .metadata.generation==$p.generation and .metadata.deletionTimestamp==null and
 .metadata.labels["trg32.io/pilot"]==$run and .spec.replicas==0 and (.status.replicas//0)==0 and
 (.spec.template.spec.containers|length)==1 and
 .spec.template.spec.containers[0].image==$c[0].images[if (["target","witness","client"]|index($role))!=null then "probe" else $role end] and
 .spec.template.spec.nodeSelector["kubernetes.io/hostname"]==$node)|
 [{op:"test",path:"/metadata/uid",value:.metadata.uid},{op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
 {op:"test",path:"/spec/replicas",value:0},{op:"replace",path:"/spec/replicas",value:1}]')
 k -n "$space" patch deployment "$role" --type=json -p "$patch" -o name >&2
}
