# Sourced by start.sh inside the inherited error capture. No grants yet.
stage=placement
cp retry.json "$work/"
for item in stage basis;do
  sum=$(sha256sum "$item.json")
  [[ "$sum" == "$(jq -er --arg item "$item" 'if $item=="basis" then .prior_state_sha256 else .stage_sha256 end' prefix.json)  $item.json" ]]
done
jq -e --arg run "$run" --slurpfile i "$inv" --slurpfile c "$cfg" '
 .kind=="fresh-second/v1" and .scope==$run and .inventory==$i[0] and .settings==$c[0] and
 .journal.uid==$i[0].journal_uid and .journal.data=={bootstrap:"trg32/v1"} and
 .deployed["target-b"].uid==$i[0].workload_uid and (.deployed|length)==7' prefix.json >/dev/null
jq -e --arg run "$run" --slurpfile c "$cfg" '
 .attempt==$run and .scope==$run and .agent==$c[0].images.agent and .retry_of==null and
 .revision=="renewal2-independent" and (.prior_pods|length)>=3' retry.json >/dev/null
for space in trg31-system trg31-controls trg31-protected;do
 k -n "$space" get pods -o json |jq -e '(.items|length)==0' >/dev/null
 k -n "$space" get cm trg31-probes-b -o json |jq -ce --arg space "$space" --arg run "$run" --slurpfile p prefix.json '
   $p[0].probes[$space] as $prior|
   select(.metadata.uid==$prior.uid and .metadata.resourceVersion==$prior.rv and .metadata.labels["trg32.io/pilot"]==$run and
     .metadata.deletionTimestamp==null and .data=={"plan.json":"{}"} and .immutable!=true)|
   {ns:$space,uid:.metadata.uid,rv:.metadata.resourceVersion}' > "$work/hold-$space.json"
done
assert_old(){
 sys get configmap trg32-pilot-c-02 -o json |
   jq -e --slurpfile b basis.json '.metadata.deletionTimestamp==null and
     {uid:.metadata.uid,rv:.metadata.resourceVersion,data}==$b[0].journal' >/dev/null
 pro get cm trg31-anchor trg31-decision -o json |
   jq -e --slurpfile b basis.json '([.items[]|{name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,data}]|sort_by(.name))==$b[0].local' >/dev/null
 pro get deployment target -o json |
   jq -e --slurpfile b basis.json '.metadata.uid==($b[0].deployments[]|select(.name=="target")|.uid) and .spec.replicas==0 and
    (.status.replicas//0)==0 and .metadata.deletionTimestamp==null and .spec.template==$b[0].template' >/dev/null
 pro get artifacttrustassessments.trust.trustgap.io assessment -o json |
   jq -e --slurpfile b basis.json '.metadata.uid==$b[0].ata.uid and .metadata.generation==$b[0].ata.generation and
    .metadata.deletionTimestamp==null and .status.trustState=="REVOKED" and .spec==$b[0].ata.spec' >/dev/null
}
assert_policy(){
 local kind
 for kind in networkpolicies.networking.k8s.io ciliumnetworkpolicies.cilium.io;do
  pro get "$kind" -o json |jq -e --slurpfile b basis.json '
   (.items|length)==1 and all(.items[];. as $o|.metadata.deletionTimestamp==null and
      any($b[0].policies[];.uid==$o.metadata.uid and .name==$o.metadata.name and .spec==$o.spec and
        .owners==$o.metadata.ownerReferences and .labels==$o.metadata.labels))' >/dev/null
 done
}
assert_old
assert_policy
fresh=$(pro get cm trg31-anchor-b trg31-decision-b --ignore-not-found -o name)
[[ -z $fresh ]]
pro get artifacttrustassessments.trust.trustgap.io assessment-b -o json|jq -e --slurpfile p prefix.json '
 .metadata.uid==$p[0].inventory.assessment_uid and .metadata.generation==1 and .metadata.deletionTimestamp==null and
 .spec==$p[0].ata and (.status==null or .status=={})' >/dev/null
sys get cm "$run" -o json|jq -e --slurpfile p prefix.json '
 .metadata.uid==$p[0].journal.uid and .metadata.resourceVersion==$p[0].journal.rv and .data==$p[0].journal.data' >/dev/null
# All dry runs before the first template change. Live patch checks original UID, RV and entire spec.
for pass in server none;do
 for name in client controller observer source webhook witness;do
  case $name in client|witness) space=trg31-controls;;*) space=trg31-system;;esac
  patch=$(jq -ce --arg n "$name" --arg ns "$space" '.[$n]|select(.namespace==$ns and .name==$n)|.patch' stage.json)
  k -n "$space" patch deployment "$name" --type=json -p "$patch" --dry-run="$pass" -o json |
   jq -ce --arg n "$name" --slurpfile p prefix.json '
     select(.metadata.uid==$p[0].deployed[$n].uid and .metadata.deletionTimestamp==null and
       .metadata.labels["trg32.io/pilot"]=="trg32-pilot-c-02" and .spec==$p[0].deployed[$n].spec)|
     {name:.metadata.name,uid:.metadata.uid,generation:.metadata.generation}' > "$work/placed-$name.json"
 done
done
pro get deployment target-b -o json|jq -ce --arg run "$run" --slurpfile p prefix.json '
 select(.metadata.uid==$p[0].inventory.workload_uid and .metadata.labels["trg32.io/pilot"]==$run and
  .metadata.deletionTimestamp==null and .metadata.generation==1 and .spec==$p[0].deployed["target-b"].spec)|
 {name:.metadata.name,uid:.metadata.uid,generation:.metadata.generation}' > "$work/placed-target-b.json"
jq -sce 'select(length==7)|{deployments:sort_by(.name)}' "$work"/placed-*.json > "$work/staged.json"
