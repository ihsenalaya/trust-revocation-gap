#!/bin/sh
# Enrol a single internal API bridge. No privileged token reaches the running relay.
set -eu
set +x
die() { echo "REFUSED $1" >&2; exit 3; }
for t in kubectl jq awk sha256sum; do command -v "$t" >/dev/null 2>&1 || die "$t"; done
test "$#" -eq 5 || die arguments
file=$1
oldfile=$5
ns=trg32-nv
uid=$4
test "$(sha256sum "$file" | awk '{print $1}')" = "$3" || die digest
test -n "$2" && test "$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')" = "$2" || die cluster
run=$(jq -er '.items[0].metadata.labels["trg31.io/nv-install"]|select(test("^nv32-[a-z0-9]{8}$"))' "$file")
kubectl get namespace "$ns" -o json | jq -e --arg run "$run" --arg uid "$uid" '
 select(.metadata.labels["trg31.io/nv-install"]==$run and .metadata.uid==$uid and
        .metadata.name=="trg32-nv" and .metadata.deletionTimestamp==null)' >/dev/null || die namespace
jq -e --arg run "$run" --arg uid "$uid" '
 .kind=="List" and (.items|length)==2 and
 all(.items[]; .metadata.namespace=="trg32-nv" and .metadata.name=="nv32-bridge" and
 .metadata.labels["trg31.io/nv-install"]==$run and .metadata.annotations["trg31.io/nv-namespace-uid"]==$uid) and
 .items[0].kind=="ConfigMap" and .items[0].immutable==true and
 .items[1].kind=="Pod" and .items[1].spec.automountServiceAccountToken==false and
 (.items[1].spec.containers|length)==1 and
 all(.items[1].spec.containers[0].volumeMounts[]; .name!="admin")' "$file" >/dev/null || die shape
k(){ kubectl -n "$ns" "$@"; }
# Reprise technique d'un init arrêté avant la mise en écoute HTTPS.
k get deploy neuvector-controller-pod -o json | jq -e --arg run "$run" '
 .metadata.labels["trg31.io/nv-install"]==$run and .status.observedGeneration==.metadata.generation and
 .status.readyReplicas==1 and .status.updatedReplicas==1' >/dev/null || die controller
cm=$(k get cm nv32-bridge -o json)
printf '%s' "$cm" |jq -e --arg run "$run" --arg uid "$uid" --slurpfile doc "$oldfile" '
 .metadata.labels["trg31.io/nv-install"]==$run and .metadata.annotations["trg31.io/nv-namespace-uid"]==$uid and
 .immutable==true and .data==$doc[0].items[0].data' >/dev/null || die code
old=$(k get pod nv32-bridge -o json)
printf '%s' "$old"|jq -e --arg run "$run" --arg uid "$uid" --slurpfile doc "$oldfile" '
 .metadata.labels["trg31.io/nv-install"]==$run and
 .metadata.annotations["trg31.io/nv-namespace-uid"]==$uid and
 .metadata.annotations["trg31.io/code"]==$doc[0].items[1].metadata.annotations["trg31.io/code"] and
 .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[]|length)==0 and
 .status.phase=="Failed" and .status.initContainerStatuses[0].state.terminated.exitCode==3 and
 (.status.containerStatuses[0].containerID//"")==""' >/dev/null || die previous
k logs nv32-bridge -c bootstrap | grep -Eq '^REFUSED (TypeError|login_no_token|nv_POST_auth_401|nv_POST_api_key_400|nv_POST_user_role_400|KeyError|nv_GET_user_role_403|nv_GET_user_role_404|unconfirmed_create|nv_POST_user_role_409|nv_POST_api_key_403|nv_GET_api_key_404|wrong_role|rights|key_scope)( [0-9,]+)?$' || die init
printf '%s' "$old"|jq -ce '{apiVersion:"v1",kind:"DeleteOptions",preconditions:(.metadata|{uid,resourceVersion})}' |
 kubectl delete --raw="/api/v1/namespaces/$ns/pods/nv32-bridge" -f - >/dev/null
k wait --for=delete pod/nv32-bridge --timeout=10s || test -z "$(k get pod nv32-bridge --ignore-not-found=true -o name)"
printf '%s' "$cm"|jq -ce '{apiVersion:"v1",kind:"DeleteOptions",preconditions:(.metadata|{uid,resourceVersion})}' |
 kubectl delete --raw="/api/v1/namespaces/$ns/configmaps/nv32-bridge" -f - >/dev/null
jq -c '.items[0]' "$file"|k create -f - -o name
jq -c '.items[1]|.spec.initContainers[0].env+=[{name:"NV_BOOTSTRAP_ROTATED",value:"yes"}]' "$file"|k create -f - -o name
k wait --for=condition=Ready pod/nv32-bridge --timeout=20s || { k logs nv32-bridge -c bootstrap;exit 3; }
k logs nv32-bridge -c bootstrap
