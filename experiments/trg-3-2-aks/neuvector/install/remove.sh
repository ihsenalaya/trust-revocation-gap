#!/bin/sh
# Only after experiment shutdown, restored targets, export and verification.
set -eu
set +x
die() { echo "REFUSED $1" >&2; exit 3; }
for util in kubectl jq awk sha256sum; do
    command -v "$util" >/dev/null 2>&1 || die "$util"
done
test "$#" -eq 4 || die usage
doc=$1
ns=trg32-nv
uid=$4
test "$(sha256sum "$doc" | awk '{print $1}')" = "$3" || die digest
test -n "$2" && test "$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')" = "$2" || die cluster
run=$(jq -er '.items[0].metadata.labels["trg31.io/nv-install"]|select(test("^nv32-[a-z0-9]{8}$"))' "$doc")
check_namespace() {
    kubectl get namespace "$ns" -o json | jq -cer --arg run "$run" --arg uid "$uid" '
      select(.metadata.labels["trg31.io/nv-install"]==$run and .metadata.uid==$uid and
             .metadata.name=="trg32-nv" and .metadata.deletionTimestamp==null) | .metadata |
      select(.uid|test("^[0-9a-f-]{36}$")) | {uid,resourceVersion}'
}
pin=$(check_namespace) || die namespace
test -n "$pin" || die namespace_uid
api=/api/v1
rb=/apis/rbac.authorization.k8s.io/v1
app=/apis/apps/v1
net=/apis/networking.k8s.io/v1
inspect_object() {
    prefix=$1
    kind=$2
    name=$3
    target=$4
    case "$prefix" in
      /apis/*) resource="$kind.$(printf '%s' "$prefix"|awk -F/ '{print $3}')";;
      *) resource=$kind;;
    esac
    if test "$target" = "$ns"; then
        suffix="/namespaces/$ns"
        source=$(kubectl -n "$ns" get "$resource" "$name" --ignore-not-found=true -o json) || die read
    else
        test "$name" = trg32-nv-reader || die cluster_scope
        suffix=""
        source=$(kubectl get "$resource" "$name" --ignore-not-found=true -o json) || die cluster_read
    fi
    test -n "$source" || return 0
    body=$(printf '%s' "$source" | jq -ce --arg uid "$uid" --arg run "$run" --arg target "$target" --arg name "$name" '
      .metadata|select(.name==$name and (.namespace//"")==$target and
        .labels["trg31.io/nv-install"]==$run and .annotations["trg31.io/nv-namespace-uid"]==$uid and
        (.ownerReferences//[] | length)==0 and .deletionTimestamp==null and
        (.uid|test("^[0-9a-f-]{36}$")) and (.resourceVersion|test("^[A-Za-z0-9._-]+$"))) |
        {apiVersion:"v1",kind:"DeleteOptions",propagationPolicy:"Foreground",preconditions:{uid,resourceVersion}}') || die "ownership-$name"
    unset source
    printf '%s %s\n' "$prefix$suffix/$kind/$name" "$body"
}
list_known() {
    inspect_object "$api" pods nv32-bridge "$ns"
    inspect_object "$api" configmaps nv32-api-ca "$ns"
    inspect_object "$api" configmaps nv32-bridge "$ns"
    inspect_object "$app" daemonsets neuvector-enforcer-pod "$ns"
    inspect_object "$app" deployments neuvector-controller-pod "$ns"
    inspect_object "$rb" clusterrolebindings trg32-nv-reader ""
    inspect_object "$rb" clusterroles trg32-nv-reader ""
    inspect_object "$rb" rolebindings nv32-secret "$ns"
    inspect_object "$rb" roles nv32-secret "$ns"
    for x in neuvector-svc-controller neuvector-svc-controller-api; do inspect_object "$api" services "$x" "$ns"; done
    for x in controller enforcer; do inspect_object "$api" serviceaccounts "$x" "$ns"; done
    for x in neuvector-bootstrap-secret nv32-api-tls nv32-internal; do inspect_object "$api" secrets "$x" "$ns"; done
    for x in nv32-bridge nv32-controller nv32-members nv32-dns nv32-deny; do inspect_object "$net" networkpolicies "$x" "$ns"; done
}
# First verify every candidate before touching any. Stop on any concurrent update.
known=$(list_known) || die inventory
printf '%s\n' "$known" | while read -r url body; do
    test -n "$url" || continue
    check_namespace >/dev/null || die namespace_changed
    printf '%s' "$body" | kubectl delete --raw="$url" -f - >/dev/null
    echo "REMOVED $url"
    case "$url" in
      */pods/*) kubectl -n "$ns" wait --for=delete pod/nv32-bridge --timeout=60s >/dev/null ;;
      */daemonsets/*) kubectl -n "$ns" wait --for=delete daemonset/neuvector-enforcer-pod --timeout=90s >/dev/null ;;
      */deployments/*) kubectl -n "$ns" wait --for=delete deployment/neuvector-controller-pod --timeout=90s >/dev/null ;;
    esac
done
# No namespace deletion if any resources remain except server-generated objects.
# If discovery or a read is unavailable, keep the namespace and return nonzero.
types=$(kubectl api-resources --namespaced=true --verbs=list -o name) || die discovery
test -n "$types" || die discovery
for t in $types; do
    case "$t" in
      events|events.events.k8s.io) continue ;;
    esac
    names=$(kubectl -n "$ns" get "$t" -o name) || die "access-$t"
    case "$t:$names" in
      *:|serviceaccounts:serviceaccount/default|configmaps:configmap/kube-root-ca.crt) ;;
      *) die "nonempty-$t" ;;
    esac
done
pin=$(check_namespace) || die namespace_changed
printf '%s' "$pin" | jq -ce '{apiVersion:"v1",kind:"DeleteOptions",preconditions:.}' |
    kubectl delete --raw="/api/v1/namespaces/$ns" -f - >/dev/null
kubectl wait --for=delete "namespace/$ns" --timeout=90s >/dev/null
for t in clusterroles clusterrolebindings; do
    remaining=$(kubectl get "$t" trg32-nv-reader --ignore-not-found=true -o name) || die verification
    test -z "$remaining" || die "remaining-$t"
done
echo "REMOVAL VERIFIED $run"
