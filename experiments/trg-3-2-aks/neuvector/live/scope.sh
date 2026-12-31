scope
for x in bash kubectl base64 openssl awk tar mktemp tail jq sha256sum date sleep cp mkdir; do command -v "$x" >/dev/null;done
[[ $EPOCHREALTIME =~ ^[0-9]+[.,][0-9]+$ ]]
[[ -f invoke.sh ]]
n0=$(jq -er '.nodes[0]' "$cfg")
n1=$(jq -er '.nodes[1]' "$cfg")
engine=$(jq -er .position.arm "$cfg")
stimulus=$(jq -er .position.stimulus "$cfg")
phase=$(jq -er .phase "$cfg")
campaign=$(jq -er .campaign "$cfg")
pimg=$(jq -er .python "$cfg")
[[ $engine == TRG32 || $engine == NeuVector ]]
[[ $stimulus == quarantine || $stimulus == control ]]
[[ $n0 != "$n1" && $n0 =~ ^aks-[0-9a-z-]+$ && $n1 =~ ^aks-[0-9a-z-]+$ ]]
[[ $phase == comparison || $phase == qualification ]]
[[ $BRIDGE_UID =~ ^[0-9a-f-]{36}$ && $NV_UID =~ ^[0-9a-f-]{36}$ ]]
nv(){ k -n trg32-nv "$@"; }
[[ $(k get namespace trg32-nv -o jsonpath='{.metadata.uid}') == "$NV_UID" ]]
nv get pod nv32-bridge -o json|jq -e --arg b "$BRIDGE_UID" '.metadata.uid==$b and .status.phase=="Running" and .metadata.deletionTimestamp==null and .status.containerStatuses[0].ready==true' >/dev/null
nodes=$(k get node "$n0" "$n1" -o json|jq -ce '
 [.items[]|select(.status.nodeInfo.architecture=="amd64" and .status.nodeInfo.operatingSystem=="linux" and
 .metadata.labels["kubernetes.io/hostname"]==.metadata.name and
 (.status.nodeInfo.containerRuntimeVersion|startswith("containerd://")) and
 any(.status.conditions[];.type=="Ready" and .status=="True") and all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False"))|
 {NODE_NAME:.metadata.name,NODE_UID:.metadata.uid,BOOT_ID:.status.nodeInfo.bootID}]|select(length==2 and (map(.BOOT_ID)|unique|length)==2)')
host(){
 case "$1" in
  client|witness|timer0|timer1|cost0|cost1) jq -er --arg r "$1" '.[$r].spec.nodeSelector["kubernetes.io/hostname"]' "$cfg";;
  *) printf '%s' "$node";;
 esac
}
[[ -z $(pro get deployment target --ignore-not-found -o name) ]]
[[ -z $(pro get artifacttrustassessments.trust.trustgap.io assessment --ignore-not-found -o name) ]]
[[ -z $(pro get pods -l trg31.io/target=target -o name) ]]
[[ -z $(sys get cm "$run" --ignore-not-found -o name) ]] || { echo "existing journal retained" >&2;exit 4; }
for a in "$ns" "$sys";do
 [[ -z $(k -n "$a" get networkpolicies -o name) ]] || { echo "unresolved filter" >&2;exit 4; }
done
hasCnp=$(k api-resources --api-group=cilium.io -o name)
if [[ $hasCnp == *ciliumnetworkpolicies.cilium.io* ]];then
 for a in "$ns" "$sys";do [[ -z $(k -n "$a" get ciliumnetworkpolicies.cilium.io -o name) ]];done
fi
if [[ $hasCnp == *ciliumclusterwidenetworkpolicies.cilium.io* ]];then
 [[ -z $(k get ciliumclusterwidenetworkpolicies.cilium.io -o name) ]] || { echo "cluster policy requires independent scope check" >&2;exit 4; }
fi
nv get ds neuvector-enforcer-pod -o json|jq -e '.status.numberReady==2 and .status.numberMisscheduled==0 and .status.updatedNumberScheduled==2' >/dev/null
nv get deploy neuvector-controller-pod -o json|jq -e '.status.readyReplicas==1 and .status.availableReplicas==1' >/dev/null
