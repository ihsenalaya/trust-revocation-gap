#!/bin/bash
# Azure Run Command only. Snapshot receipts contain IDs. Never publish them.
set -euo pipefail
umask 077
action=${1:?vacant, snapshot, check or retire}
case "$action" in vacant|snapshot|check|retire) ;; *) exit 64 ;; esac
digest=da3bb3297bc3e380e377de9b44a6e519cc603ba91b79eee56e91cac6c90d2b90
test "$(openssl dgst -sha256 scope.txt | awk '{print $NF}')" = "$digest"
kube_id=$(kubectl get ns kube-system -o jsonpath='{.metadata.uid}')
test "$kube_id" = "${TRG_KUBE_SYSTEM_UID:?private lab identity missing}"
sys=trg31-bg-system
lab=trg31-bg
identity=("$kube_id" "$(kubectl get ns "$sys" -o jsonpath='{.metadata.uid}')" "$(kubectl get ns "$lab" -o jsonpath='{.metadata.uid}')")
mapfile -t rows <scope.txt
for id in "${identity[@]}"; do [[ $id =~ ^[0-9a-f-]{36}$ ]]; done
if [[ $action == retire || $action == check ]]; then
    read -r -a expected <snapshot.txt
    test "${#expected[@]}" -eq "$((3+${#rows[@]}))"
    for i in 0 1 2; do test "${identity[$i]}" = "${expected[$i]}"; done
    kubectl get pods,deployments.apps,replicasets.apps,statefulsets.apps,daemonsets.apps,jobs.batch,cronjobs.batch,replicationcontrollers -n "$lab" -o json |
      jq -e '(.items|length)==0' >/dev/null
fi
readone() {
    local i=$1
    read -r mode ns kind name url <<<"${rows[$i]}"
    opts=()
    if [[ $ns != '-' ]]; then opts=(-n "$ns"); fi
    if [[ $kind == imagevalidatingpolicies.* ]]; then
        present=$(kubectl get crd imagevalidatingpolicies.policies.kyverno.io --ignore-not-found -o name)
        if [[ -z "$present" ]]; then uid=-; return; fi
    fi
    info=$(kubectl "${opts[@]}" get "$kind" "$name" --ignore-not-found -o json |
        jq -esr 'if length==0 then "-" elif length==1 then (.[0]|[.metadata.uid,.metadata.resourceVersion,(.metadata.labels["trg31.io/trg-policy"]//"-")]|@tsv) else error("ambiguous response") end')
    if [[ "$info" == - ]]; then uid=-; return; fi
    read -r uid rv tag <<<"$info"
    [[ $uid =~ ^[0-9a-f-]{36}$ && $rv =~ ^[a-zA-Z0-9._-]+$ ]]
    if [[ $mode == static || $mode == credential ]]; then
        test "$tag" = temporary || { echo "foreign $kind $name" >&2; exit 3; }
    fi
}
checkcrd() {
    if [[ $kind == customresourcedefinitions.* && $uid != - ]]; then
        local allow=${1:--}
        kubectl get "$name" -A -o json |
          jq -e --arg own "$allow" 'all(.items[]; .metadata.uid==$own and .metadata.name=="trg31-authorize")' >/dev/null
    fi
}
for i in "${!rows[@]}"; do
    readone "$i"
    case "$action" in
      vacant) test "$uid" = - || { echo "not vacant $kind $name" >&2; exit 3; } ;;
      snapshot) identity+=("$uid") ;;
      check|retire)
        [[ $uid == - || $uid == "${expected[$((i+3))]}" ]] || { echo "changed $kind $name" >&2; exit 3; }
        checkcrd "${expected[3]}"
        ;;
    esac
done
if [[ $action == snapshot ]]; then printf '%s\n' "${identity[*]}"; exit 0; fi
if [[ $action != retire ]]; then echo "checked $action ${#rows[@]}"; exit 0; fi
test "${TRG_RETIRE_CONFIRMED:-}" = "trg31-kyverno-only"
test "$(openssl dgst -sha256 snapshot.txt | awk '{print $NF}')" = "${TRG_SNAPSHOT_SHA256:?private receipt}"
for i in "${!rows[@]}"; do
    readone "$i"
    if [[ $uid == - ]]; then continue; fi
    test "$uid" = "${expected[$((i+3))]}"
    checkcrd
    jq -nc --arg uid "$uid" --arg rv "$rv" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid,resourceVersion:$rv}}' |
        kubectl delete --raw="$url" -f - >/dev/null
    kubectl "${opts[@]}" wait --for=delete "$kind/$name" --timeout=45s >/dev/null
    if [[ $kind == deployments.apps ]]; then
        live=$(kubectl -n "$sys" get pods -l app.kubernetes.io/instance=trg31-kyverno -o name)
        if [[ -n "$live" ]]; then
            kubectl -n "$sys" wait --for=delete pods -l app.kubernetes.io/instance=trg31-kyverno --timeout=50s >/dev/null
        fi
    fi
done
for i in "${!rows[@]}"; do readone "$i"; test "$uid" = -; done
echo "verified absent ${#rows[@]}"
