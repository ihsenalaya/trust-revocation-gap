#!/bin/sh
# NeuVector v5.7.0 controller/controller.go:509-536,1346-1351.
# NV_BINDINGS=apply|check|remove sh bindings.sh nv.json KUBE_UID SHA256 NS_UID
# Run remove before remove.sh. Never adopt or patch pre-existing foreign RBAC.
set -eu
set +x
umask 077
die() { echo "REFUSED $1" >&2; exit 3; }
for util in kubectl jq awk sha256sum; do
    command -v "$util" >/dev/null 2>&1 || die "$util"
done
test "$#" -eq 4 || die usage
case "${NV_BINDINGS:-}" in apply|check|remove) ;; *) die mode;; esac
doc=$1
ns=trg32-nv
uid=$4
rb=rbac.authorization.k8s.io
test "$(sha256sum "$doc" | awk '{print $1}')" = "$3" || die digest
test -n "$2" && test "$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')" = "$2" || die cluster
run=$(jq -er 'select(.kind=="List" and .items[0].kind=="Namespace" and .items[0].metadata.name=="trg32-nv")
    | .items[0].metadata.labels["trg31.io/nv-install"] | select(test("^nv32-[a-z0-9]{8}$"))' "$doc") || die render
scope() {
    kubectl get namespace "$ns" -o json | jq -e --arg run "$run" --arg uid "$uid" '
      .metadata | .name=="trg32-nv" and .labels["trg31.io/nv-install"]==$run and
      .uid==$uid and (.uid|test("^[0-9a-f-]{36}$")) and .deletionTimestamp==null' >/dev/null || die namespace
}
scope
if test "$NV_BINDINGS" != remove; then
    # No password, TLS key or other secret contents are printed or stored.
    kubectl -n "$ns" get secrets -o json | jq -e --arg uid "$uid" --arg run "$run" '
      ([.items[].metadata.name]|sort)==["neuvector-bootstrap-secret","nv32-api-tls","nv32-internal"] and
      all(.items[].metadata; .labels["trg31.io/nv-install"]==$run and
        .annotations["trg31.io/nv-namespace-uid"]==$uid and .deletionTimestamp==null)' >/dev/null || die secret_scope
    for sa in controller enforcer; do
        kubectl -n "$ns" get serviceaccount "$sa" -o json | jq -e --arg uid "$uid" --arg run "$run" '
          .metadata | .labels["trg31.io/nv-install"]==$run and
          .annotations["trg31.io/nv-namespace-uid"]==$uid and .deletionTimestamp==null' >/dev/null || die service_account
    done
fi
expected() {
    jq -cn --arg kind "$1" --arg name "$2" --arg uid "$uid" --arg ns "$ns" --arg run "$run" '
      ($name=="neuvector-binding-secret") as $reader |
      {apiVersion:"rbac.authorization.k8s.io/v1",kind:$kind,
       metadata:{namespace:$ns,name:$name,labels:{"trg31.io/nv-install":$run},
         annotations:{"trg31.io/nv-namespace-uid":$uid,"trg31.io/nv-rbac":"secret-v1"}}} +
      (if $kind=="Role" then
        {rules:[{apiGroups:[""],resources:["secrets"],verbs:(if $reader then ["get","watch","list"] else ["create","patch","update"] end)}]}
       else
        {roleRef:{apiGroup:"rbac.authorization.k8s.io",kind:"Role",name:$name},
         subjects:((if $reader then ["controller","enforcer"] else ["controller"] end) |
            map({kind:"ServiceAccount",namespace:$ns,name:.}))}
       end)'
}
verify() {
    jq -cer --argjson want "$1" '
      select(.kind==$want.kind and .apiVersion==$want.apiVersion and
        .metadata.name==$want.metadata.name and .metadata.namespace==$want.metadata.namespace and
        .metadata.labels["trg31.io/nv-install"]==$want.metadata.labels["trg31.io/nv-install"] and
        .metadata.annotations["trg31.io/nv-namespace-uid"]==$want.metadata.annotations["trg31.io/nv-namespace-uid"] and
        .metadata.annotations["trg31.io/nv-rbac"]=="secret-v1" and .metadata.deletionTimestamp==null and
        (.metadata.ownerReferences//[] | length)==0 and .rules==$want.rules and
        .roleRef==$want.roleRef and .subjects==$want.subjects) |
      .metadata | select((.uid|test("^[0-9a-f-]{36}$")) and (.resourceVersion|test("^[A-Za-z0-9._-]+$"))) |
      {uid,resourceVersion}'
}
inventory() {
    for kind in "$@"; do
        case "$kind" in Role) resource=roles;; RoleBinding) resource=rolebindings;; *) die kind;; esac
        for name in neuvector-binding-secret neuvector-binding-secret-controller; do
            want=$(expected "$kind" "$name") || die spec
            obj=$(kubectl -n "$ns" get "$resource.$rb" "$name" --ignore-not-found=true -o json) || die read
            if test -z "$obj"; then
                case "$NV_BINDINGS" in
                  check) die "missing-$name";;
                  apply) printf '%s %s %s %s\n' "$resource" "$name" new "$want";;
                esac
            else
                pin=$(printf '%s' "$obj" | verify "$want") || die "ownership-$name"
                printf '%s %s %s %s\n' "$resource" "$name" found "$pin"
            fi
        done
    done
}
if test "$NV_BINDINGS" = remove; then
    rows=$(inventory RoleBinding Role) || die inventory
else
    rows=$(inventory Role RoleBinding) || die inventory
fi
printf '%s\n' "$rows" | while read -r resource name state data; do
    test -n "$resource" || continue
    case "$NV_BINDINGS:$state" in
      apply:new)
        scope
        obj=$(printf '%s' "$data" | kubectl -n "$ns" create -f - -o json) || die create
        printf '%s' "$obj" | verify "$data" >/dev/null || die admission
        echo "CREATED $resource/$name";;
      remove:found)
        scope
        url="/apis/$rb/v1/namespaces/$ns/$resource/$name"
        printf '%s' "$data" | jq -ce '{apiVersion:"v1",kind:"DeleteOptions",preconditions:.}' |
          kubectl delete --raw="$url" -f - >/dev/null || die delete
        echo "REMOVED $resource/$name";;
    esac
done
scope
final=$(inventory Role RoleBinding) || die reread
if test "$NV_BINDINGS" = remove; then
    test -z "$final" || die remaining
else
    test "$(printf '%s\n' "$final" | awk '$3=="found"{i++}END{print i+0}')" -eq 4 || die incomplete
fi
echo "BINDINGS VERIFIED $NV_BINDINGS $run"
