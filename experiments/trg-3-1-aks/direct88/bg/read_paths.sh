#!/bin/sh
# Private readback on the already selected lab cluster. GET only. Do not print raw data publicly.
# No calls to Pods, agent sockets, IMDS, public or third-party destinations.
set -eu
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || exit 64
[ "$1" = bg31-261230-01 ] || exit 64
case "${2:-local}" in local|ccnp) ;; *) exit 64;; esac
ns=trg31-bg
fetch() {
    if payload=$(kubectl --request-timeout=8s get --raw="$1" 2>/dev/null); then
        printf '%s' "$payload" | jq -ce "$2" || exit 3
    else
        printf 'null'
    fi
}
# Keep only evidence relevant for this namespace. The negative inventory uses
# limit=1. Never print an object outside of the lab.
presence='if (.items|type)=="array" and (.items|length)>0 then "PRESENT"
    elif .items==[] and (.metadata.continue//"")=="" and (.metadata.resourceVersion|type)=="string" then "EMPTY"
    else "UNKNOWN" end'
printf '{"run":"bg31-261230-01","lab":'
fetch "/apis/networking.k8s.io/v1/namespaces/$ns/networkpolicies" '
 if (.items|type)=="array" and (.metadata.continue//"")=="" then
 [.items[]|{kind,apiVersion,spec,metadata:(.metadata|{name,namespace,uid,resourceVersion,labels,deletionTimestamp})}]
 else error("partial inventory") end'
printf ',"cnp":'
fetch "/apis/cilium.io/v2/namespaces/$ns/ciliumnetworkpolicies?limit=1" "$presence"
printf ',"ccnp":'
if [ "${2:-local}" = ccnp ]; then
    fetch '/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies?limit=1' "$presence"
else
    printf 'null'
fi
printf ',"subjects":{'
comma=
for side in blue green sink; do
    printf '%s"%s":{"pod":' "$comma" "$side"
    fetch "/api/v1/namespaces/$ns/pods/bg-$side" '
       {kind,apiVersion,metadata:(.metadata|{name,namespace,uid,resourceVersion,labels,deletionTimestamp}),
       spec:(.spec|{nodeName,hostNetwork,serviceAccountName,automountServiceAccountToken,
         images:[.containers[].image]}),
       status:(.status|{phase,podIP,podIPs,hostIP})}'
    printf ',"cep":'
    fetch "/apis/cilium.io/v2/namespaces/$ns/ciliumendpoints/bg-$side" '
       {kind,apiVersion,metadata:(.metadata|{name,namespace,uid,resourceVersion,ownerReferences,deletionTimestamp}),
        status:(.status|{id,state,identity,networking,policy})}'
    printf '}'
    comma=,
done
printf '}}\n'
