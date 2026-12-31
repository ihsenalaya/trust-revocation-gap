# Namespace is shared with the independent B objects at rest.
# Accept their exact pinned identities, not an arbitrary extra Deployment or deny.
guard_b(){
 local kind
 sys get cm trg32-pilot-c-09 -o json |jq -e --slurpfile b basis.json '
   .metadata.deletionTimestamp==null and {uid:.metadata.uid,rv:.metadata.resourceVersion,data}==$b[0].sibling.journal' >/dev/null
 pro get deployment target-b -o json|jq -e --slurpfile b basis.json '
  .metadata.deletionTimestamp==null and .metadata.uid==$b[0].sibling.target.uid and .spec==$b[0].sibling.target.spec and
  .metadata.labels["trg32.io/pilot"]=="trg32-pilot-c-09" and .spec.replicas==0 and (.status.replicas//0)==0' >/dev/null
 pro get artifacttrustassessments.trust.trustgap.io assessment-b -o json|jq -e --slurpfile b basis.json '
  .metadata.deletionTimestamp==null and .metadata.uid==$b[0].sibling.ata.uid and .spec==$b[0].sibling.ata.spec and
  .status.trustState=="REVOKED" and .status.observedGeneration==.metadata.generation' >/dev/null
 pro get cm trg31-anchor-b trg31-decision-b -o json|jq -e --slurpfile b basis.json '
  all(.items[];.metadata.deletionTimestamp==null) and
  ([.items[]|{name:.metadata.name,uid:.metadata.uid,rv:.metadata.resourceVersion,data}]|sort_by(.name))==$b[0].sibling.local' >/dev/null
 for kind in networkpolicies.networking.k8s.io ciliumnetworkpolicies.cilium.io;do
  pro get "$kind" -o json|jq -e --arg state "$1" --slurpfile b basis.json '
   def matches($pol): . as $o|
     .metadata.deletionTimestamp==null and any($pol[];.uid==$o.metadata.uid and .name==$o.metadata.name and
       .spec==$o.spec and .owners==$o.metadata.ownerReferences and .labels==$o.metadata.labels);
   ([.items[]|select(matches($b[0].sibling.policies))]|length)==1 and
   (if $state=="both" then (.items|length)==2 and ([.items[]|select(matches($b[0].policies))]|length)==1
    else $state=="only-b" and (.items|length)==1 end)' >/dev/null
 done
}
