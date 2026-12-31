#!/bin/sh
# Input is the private render.py output. Only for the already selected private lab context.
set -eu
set +x
umask 077
die() { echo "REFUSED $1" >&2; exit 3; }
for util in kubectl jq openssl base64 mktemp rm rmdir sha256sum awk; do
    command -v "$util" >/dev/null 2>&1 || die "$util"
done
test "$#" -eq 3 || die usage
doc=$1
ns=trg32-nv
test "$(sha256sum "$doc" | awk '{print $1}')" = "$3" || die digest
test -n "$2" && test "$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')" = "$2" || die cluster
run=$(jq -er '.items[0].metadata.labels["trg31.io/nv-install"]|select(test("^nv32-[a-z0-9]{8}$"))' "$doc")
jq -e --arg run "$run" --arg ns "$ns" '
  .kind=="List" and (.items|length)==16 and .items[0].kind=="Namespace" and .items[0].metadata.name==$ns and
  all(.items[]; .metadata.labels["trg31.io/nv-install"]==$run and
    (if .kind=="ClusterRole" or .kind=="ClusterRoleBinding" then .metadata.name=="trg32-nv-reader"
     elif .kind=="Namespace" then .metadata.name==$ns
     else .metadata.namespace==$ns end)) and
  all(.items[]|select(.kind=="ClusterRole"); all(.rules[].verbs[]; .=="get" or .=="list" or .=="watch")) and
  all(.items[]|select(.kind=="Service"); (.spec.type//"ClusterIP")=="ClusterIP" and .spec.externalIPs==null) and
  (.items[-2].kind=="Deployment") and (.items[-1].kind=="DaemonSet")' "$doc" >/dev/null || die scope
absent() {
    found=$(kubectl get "$1" "$2" --ignore-not-found=true -o name) || die "$1-access"
    test -z "$found" || die "$1-exists"
}
absent namespace "$ns"
absent clusterrole trg32-nv-reader
absent clusterrolebinding trg32-nv-reader
for node in $(jq -er '.items[-1].spec.template.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchFields[0].values[]' "$doc"); do
    kubectl get node "$node" -o json | jq -e --arg node "$node" '
        .metadata.name==$node and .status.nodeInfo.operatingSystem=="linux" and .status.nodeInfo.architecture=="amd64" and
        (.status.nodeInfo.containerRuntimeVersion|startswith("containerd://")) and
        any(.status.conditions[]; .type=="Ready" and .status=="True") and (.spec.unschedulable!=true)' >/dev/null || die node
done
for resource in namespaces clusterroles.rbac.authorization.k8s.io clusterrolebindings.rbac.authorization.k8s.io; do
    for verb in create get delete; do
        kubectl auth can-i "$verb" "$resource" --quiet || die "$verb-$resource"
    done
done
for resource in serviceaccounts services secrets roles.rbac.authorization.k8s.io rolebindings.rbac.authorization.k8s.io deployments.apps daemonsets.apps networkpolicies.networking.k8s.io; do
    for verb in create get delete; do
        kubectl auth can-i "$verb" "$resource" -n "$ns" --quiet || die "$verb-$resource"
    done
done
scratch=$(mktemp -d)
test -d "$scratch" && test -n "$scratch" || die scratch
wipe() {
    for name in api int; do
        rm -f "$scratch/$name.ca.crt" "$scratch/$name.ca.key" "$scratch/$name.key" "$scratch/$name.crt" "$scratch/$name.csr" "$scratch/$name.ext"
    done
    rm -f "$scratch/bootstrap"
    rmdir "$scratch"
}
trap wipe EXIT
trap 'exit 3' HUP INT TERM
issue() {
    kind=$1 common=$2 sans=$3 purpose=$4
    stem="$scratch/$kind"
    openssl genrsa -out "$stem.ca.key" 2048 >/dev/null 2>&1
    openssl req -new -x509 -sha256 -days 2 -key "$stem.ca.key" -out "$stem.ca.crt" \
      -subj "/CN=$run-$kind" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
    openssl genrsa -out "$stem.key" 2048 >/dev/null 2>&1
    openssl req -new -sha256 -key "$stem.key" -out "$stem.csr" -subj "/CN=$common"
    printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment,dataEncipherment\nextendedKeyUsage=%s\nsubjectAltName=%s\n' "$purpose" "$sans" > "$stem.ext"
    openssl x509 -req -sha256 -days 1 -in "$stem.csr" -CA "$stem.ca.crt" -CAkey "$stem.ca.key" \
      -set_serial 1 -out "$stem.crt" -extfile "$stem.ext"
    openssl verify -purpose sslserver -verify_hostname "$common" -CAfile "$stem.ca.crt" "$stem.crt" >/dev/null
}
svc=neuvector-svc-controller-api.trg32-nv.svc
issue api "$svc" "DNS:$svc,DNS:$svc.cluster.local" serverAuth
issue int Neuvector DNS:Neuvector serverAuth,clientAuth
openssl verify -purpose sslclient -CAfile "$scratch/int.ca.crt" "$scratch/int.crt" >/dev/null
printf 'Aa9!%s' "$(openssl rand -hex 18)" > "$scratch/bootstrap"
test "$(awk '{print length($0)}' "$scratch/bootstrap")" = 40 || die bootstrap

jq -c '.items[0]' "$doc" | kubectl create -f - -o name
uid=$(kubectl get namespace "$ns" -o json | jq -er --arg run "$run" 'select(.metadata.labels["trg31.io/nv-install"]==$run)|.metadata.uid')
test -n "$uid" || die namespace
echo "NAMESPACE_UID $uid"
set_ns() {
    jq -ce --arg uid "$uid" --arg run "$run" '
      .metadata.annotations["trg31.io/nv-namespace-uid"]=$uid |
      .metadata.labels["trg31.io/nv-install"]=$run'
}
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13; do
    jq -c ".items[$i]" "$doc" | set_ns | kubectl create -f - -o name
done
# Explicitly check admission of the Pod templates before generating actual workloads.
for i in 14 15; do
    jq -c ".items[$i]" "$doc" | set_ns | kubectl create --dry-run=server -f - -o name
    jq -c ".items[$i].spec.template" "$doc" | jq -ce --arg ns "$ns" '
      .kind="Pod" | .apiVersion="v1" | .metadata.namespace=$ns | .metadata.generateName="nv32-preview-"' \
      | kubectl create --dry-run=server -f - -o name
done
secret() {
    kubectl -n "$ns" create secret generic "$@" --dry-run=client -o json | set_ns |
      kubectl -n "$ns" create -f - -o name
}
secret neuvector-bootstrap-secret --from-file=bootstrapPassword="$scratch/bootstrap"
for i in int api; do
    name=nv32-internal
    if test "$i" = api; then name=nv32-api-tls; fi
    secret "$name" --from-file=tls.key="$scratch/$i.key" --from-file=tls.crt="$scratch/$i.crt" --from-file=ca.crt="$scratch/$i.ca.crt"
done
for i in 14 15; do
    jq -c ".items[$i]" "$doc" | set_ns | kubectl create -f - -o name
done
echo "CREATED $run awaiting readiness and identity verification"
