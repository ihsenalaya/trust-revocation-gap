#!/bin/sh
# Enrol a single internal API bridge. No privileged token reaches the running relay.
set -eu
set +x
die() { echo "REFUSED $1" >&2; exit 3; }
for t in kubectl jq awk sha256sum; do command -v "$t" >/dev/null 2>&1 || die "$t"; done
test "$#" -eq 4 || die arguments
file=$1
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
for resource in pod/nv32-bridge configmap/nv32-api-ca configmap/nv32-bridge; do
    obj=$(k get "$resource" --ignore-not-found=true -o name) || die read
    test -z "$obj" || die occupied
done
k get deployment neuvector-controller-pod -o json | jq -e --arg run "$run" '
 .metadata.labels["trg31.io/nv-install"]==$run and .status.observedGeneration==.metadata.generation and
 .status.readyReplicas==1 and .status.updatedReplicas==1' >/dev/null || die controller
k get daemonset neuvector-enforcer-pod -o json | jq -e --arg run "$run" '
 .metadata.labels["trg31.io/nv-install"]==$run and .status.observedGeneration==.metadata.generation and
 .status.numberReady==2 and .status.updatedNumberScheduled==2 and .status.desiredNumberScheduled==2 and
 .status.numberMisscheduled==0' >/dev/null || die daemonset
k get secret nv32-api-tls -o json | jq -ce --arg uid "$uid" --arg run "$run" '
 select(.metadata.labels["trg31.io/nv-install"]==$run and .metadata.annotations["trg31.io/nv-namespace-uid"]==$uid
        and (.data["ca.crt"]|@base64d|startswith("-----BEGIN CERTIFICATE-----"))) |
 {apiVersion:"v1",kind:"ConfigMap",immutable:true,metadata:{namespace:"trg32-nv",name:"nv32-api-ca",
 labels:{"trg31.io/nv-install":$run},annotations:{"trg31.io/nv-namespace-uid":$uid}},
 binaryData:{"ca.crt":.data["ca.crt"]}}' | k create -f - -o name
k create -f "$file" -o name
k wait --for=condition=Ready pod/nv32-bridge --timeout=45s
k logs nv32-bridge -c bootstrap
k logs nv32-bridge -c bridge
