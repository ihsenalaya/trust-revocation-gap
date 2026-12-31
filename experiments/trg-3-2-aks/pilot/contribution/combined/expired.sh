#!/bin/bash
# Only after both capture copies are verified and the controller and workload are gone.
set -euo pipefail
umask 077
: "${TICKET_SHA:?}"
[[ $(sha256sum ticket.json |cut -d' ' -f1) == "$TICKET_SHA" ]]
jq -e '.phase=="qualification" and .run=="nv32h-01-1" and .render.ns=="trg31-hc-a" and .render.sys=="trg31-hc-u" and .status.exit==0 and .status.stage=="collected"' ticket.json >/dev/null
k(){ kubectl --request-timeout=8s "$@"; }
ns=trg31-hc-a
sys=trg31-hc-u
policy=trustgap-quarantine-target
k get ns kube-system "$ns" "$sys" -o json |jq -e --slurpfile t ticket.json '
 ([.items[]|{key:.metadata.name,value:.metadata.uid}]|from_entries)==
 {"kube-system":$t[0].cluster,"trg31-hc-a":$t[0].namespace,"trg31-hc-u":$t[0].journal_namespace}' >/dev/null
prior=$(k -n "$ns" get deployment target --ignore-not-found -o name); [[ -z $prior ]]
prior=$(k -n "$sys" get pod nv32h-01-1-control nv32h-01-1-source --ignore-not-found -o name); [[ -z $prior ]]
k -n "$ns" get pods -l trg31.io/target=target -o json|jq -e '(.items|length)==0' >/dev/null
k -n "$ns" get artifacttrustassessments.trust.trustgap.io assessment -o json >ata
k -n "$ns" get networkpolicies "$policy" -o json >pol
k -n "$ns" get cm trg31-anchor -o json >anchor
k -n "$ns" get cm trg31-decision -o json >channel
k -n "$sys" get cm nv32h-01-1 -o json >journal
jq -cne --slurpfile a ata --slurpfile p pol --slurpfile j journal --slurpfile h anchor --slurpfile d channel --slurpfile t ticket.json '
  select($j[0].metadata.uid==$t[0].scope.JournalUID and $d[0].metadata.uid==$t[0].opening.channelUID and $h[0].metadata.uid==$t[0].opening.AnchorUID and $h[0].data.record==$j[0].data.record and
  ($d[0].data.state=="Unknown" or $d[0].data.state=="REVOKED") and $d[0].data.operational=="applied" and
  ($a[0].metadata.ownerReferences//[])==[] and ($a[0].metadata.finalizers//[])==[] and
  ($a[0].metadata.uid==($t[0].created[]|select(.kind=="ArtifactTrustAssessment")|.uid)) and
  $a[0].metadata.deletionTimestamp==null and $a[0].status.trustState==$d[0].data.state and
  $p[0].metadata.deletionTimestamp==null and $p[0].metadata.ownerReferences[0].uid==$a[0].metadata.uid)|
  {policy:$p[0],decision:$j[0].data,state:$d[0].data.state,assessment:{uid:$a[0].metadata.uid,resourceVersion:$a[0].metadata.resourceVersion},channel:$d[0].data}' > after.json
if [[ $1 == inspect ]];then cat after.json; exit 0;fi
[[ $1 == retire && $(sha256sum after.json|cut -d' ' -f1) == "${PROOF_SHA:?}" && $PROOF_SHA == "${REREAD_SHA:?}" ]]
# Let Kubernetes remove this sole, checked dependent by owner. No policy deletion by name.
jq -c '{apiVersion:"v1",kind:"DeleteOptions",preconditions:.assessment,propagationPolicy:"Foreground"}' after.json |
 k delete --raw="/apis/trust.trustgap.io/v1alpha1/namespaces/$ns/artifacttrustassessments/assessment" -f - >/dev/null
for i in {1..20};do
 found=$(k -n "$ns" get networkpolicies "$policy" --ignore-not-found -o name)
 owner=$(k -n "$ns" get artifacttrustassessments.trust.trustgap.io assessment --ignore-not-found -o name)
 if [[ -z $found && -z $owner ]];then echo "conditional owner retired; dependent absent";exit 0;fi
 sleep 1
done
exit 4
