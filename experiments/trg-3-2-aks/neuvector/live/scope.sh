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
# Never change another campaign's policy. Admit an empty list or one exact,
# non-selecting hc-deny per namespace. Freeze UID, resourceVersion and spec.
declare -A np_pin
np_record(){
 jq -ceS --arg n "$1" '
 select((.metadata.continue//"")=="" and (.items|type)=="array") |
 if .items==[] then [] else
   select((.items|length)==1) | .items[0] |
   select(.metadata.namespace==$n and .metadata.name=="hc-deny" and
    .metadata.deletionTimestamp==null and (.metadata.uid|test("^[0-9a-f-]{36}$")) and
    (.metadata.resourceVersion|test("^[A-Za-z0-9._-]+$")) and
    .spec=={podSelector:{matchLabels:{"trg.campaign/id":"trg31-hc"}},policyTypes:["Ingress","Egress"]}) |
   [{uid:.metadata.uid,rv:.metadata.resourceVersion,spec}] end'
}
np_same(){
 local value
 value=$(np_record "$1") || return 4
 [[ $value == "${np_pin[$1]}" ]] || return 4
}
jq -e 'all(.source,.control,.witness,.client,.timer0,.timer1,.proof,.reader,.cost0,.cost1;
 .kind=="Pod" and .metadata.labels["trg.campaign/id"]!="trg31-hc") and
 ([.setup[] | select(.kind=="Deployment") | .spec.template.metadata.labels["trg.campaign/id"]!="trg31-hc"]==[true])' "$cfg" >/dev/null
for a in "$ns" "$sys";do
 np_pin[$a]=$(k -n "$a" get networkpolicies -o json | np_record "$a") || { echo "unresolved filter" >&2;exit 4; }
done
hasCnp=$(k api-resources --api-group=cilium.io -o name)
if [[ $hasCnp == *ciliumnetworkpolicies.cilium.io* ]];then
 for a in "$ns" "$sys";do k -n "$a" get ciliumnetworkpolicies.cilium.io -o json |jq -e '.items==[]' >/dev/null;done
fi
if [[ $hasCnp == *ciliumclusterwidenetworkpolicies.cilium.io* ]];then
 k get ciliumclusterwidenetworkpolicies.cilium.io -o json |jq -e '.items==[]' >/dev/null || { echo "cluster policy requires independent scope check" >&2;exit 4; }
fi
nv get ds neuvector-enforcer-pod -o json|jq -e '.status.numberReady==2 and .status.numberMisscheduled==0 and .status.updatedNumberScheduled==2' >/dev/null
nv get deploy neuvector-controller-pod -o json|jq -e '.status.readyReplicas==1 and .status.availableReplicas==1' >/dev/null
