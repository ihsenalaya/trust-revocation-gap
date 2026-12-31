#!/bin/sh
# Input is the private render.py output. Only for the already selected private lab context.
set -eu
set +x
umask 077
die() { echo "REFUSED $1" >&2; exit 3; }
for util in kubectl jq openssl base64 mktemp rm rmdir sha256sum awk; do
    command -v "$util" >/dev/null 2>&1 || die "$util"
done
test "$#" -eq 4 || die usage
doc=$1
ns=trg32-nv
test "$(sha256sum "$doc" | awk '{print $1}')" = "$3" || die digest
test -n "$2" || die cluster
test "$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')" = "$2" || die cluster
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
# Recovery only at the API boundary before dry-run of both work loads.
uid=$4
test -n "$uid" || die missing-uid
kubectl get namespace "$ns" -o json | jq -e --arg run "$run" --arg uid "$uid" '
 .metadata.uid==$uid and .metadata.labels["trg31.io/nv-install"]==$run and .metadata.deletionTimestamp==null' >/dev/null || die namespace
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13; do
    obj=$(jq -ce ".items[$i]" "$doc")
    kind=$(printf '%s' "$obj"|jq -er .kind)
    name=$(printf '%s' "$obj"|jq -er .metadata.name)
    kubectl get "$kind" "$name" -n "$ns" -o json | jq -e --arg uid "$uid" --arg run "$run" --argjson expect "$obj" '
     .kind==$expect.kind and .apiVersion==$expect.apiVersion and .metadata.deletionTimestamp==null and
     .metadata.annotations["trg31.io/nv-namespace-uid"]==$uid and .metadata.labels["trg31.io/nv-install"]==$run and
     .rules==$expect.rules and .roleRef==$expect.roleRef and .subjects==$expect.subjects and
     (if .kind=="NetworkPolicy" then (.spec|.ingress=(.ingress//[])|.egress=(.egress//[]))==($expect.spec|.ingress=(.ingress//[])|.egress=(.egress//[]))
      elif .kind=="Service" then .spec.type=="ClusterIP" and .spec.externalIPs==null and .spec.selector==$expect.spec.selector and
       (.spec.ports|length)==($expect.spec.ports|length) and (.spec.ports|contains($expect.spec.ports))
      else true end)' >/dev/null || die "changed-$i"
done
for type in deploy daemonset pods; do
    existing=$(kubectl -n "$ns" get "$type" -o name) || die read
    test -z "$existing" || die busy
done
for key in neuvector-bootstrap-secret nv32-internal nv32-api-tls; do
    existing=$(kubectl -n "$ns" get secret "$key" --ignore-not-found -o name) || die read-secret
    test -z "$existing" || die occupied
done
for node in $(jq -er '.items[-1].spec.template.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchFields[0].values[]' "$doc"); do
    kubectl get node "$node" -o json | jq -e --arg node "$node" '
        .metadata.name==$node and .status.nodeInfo.operatingSystem=="linux" and .status.nodeInfo.architecture=="amd64" and
        (.status.nodeInfo.containerRuntimeVersion|startswith("containerd://")) and
        any(.status.conditions[]; .type=="Ready" and .status=="True") and (.spec.unschedulable!=true)' >/dev/null || die node
done
scratch=$(mktemp -d)
test -d "$scratch" || die scratch
test -n "$scratch" || die scratch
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

set_ns() {
    jq -ce --arg uid "$uid" --arg run "$run" '
      .metadata.annotations["trg31.io/nv-namespace-uid"]=$uid |
      .metadata.labels["trg31.io/nv-install"]=$run'
}
# "metadata.name In" matches exactly one value per term. Terms are disjunctive.
workload(){
    jq -ce --argjson i "$1" '
    .items[$i] | .spec.template.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms |=
       (select(length==1 and .[0].matchFields[0].key=="metadata.name" and .[0].matchFields[0].operator=="In"
         and (.[0].matchFields[0].values|unique|length)==2) |
         .[0] as $term | [ $term.matchFields[0].values[] as $name | $term | .matchFields[0].values=[$name]])' "$doc"
}
# Explicitly check admission of the Pod templates before generating actual workloads.
for i in 14 15; do
    workload "$i" | set_ns | kubectl create --dry-run=server -f - -o name
    workload "$i" | jq -c .spec.template | jq -ce --arg ns "$ns" '
      .kind="Pod" | .apiVersion="v1" | .metadata.namespace=$ns | .metadata.generateName="nv32-preview-"' \
      | kubectl create --dry-run=server -f - -o name
done
if test "${CHECK_ONLY:-0}" = 1; then echo dry-complete; exit 0; fi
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
    workload "$i" | set_ns | kubectl create -f - -o name
done
echo "CREATED $run awaiting readiness and identity verification"
