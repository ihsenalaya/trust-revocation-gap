#!/bin/bash
# Called on the private command host. No API token, key or admin value crosses this interface.
set -euo pipefail
set +x
umask 077
[[ $# == 5 ]] || exit 64
doc=$1
bridge_uid=$2
ns_uid=$3
cluster_uid=$4
dest=$5
for t in kubectl jq date; do command -v "$t" >/dev/null;done
[[ ! -e $dest && ! -L $dest && -f $doc ]]
[[ $bridge_uid =~ ^[a-f0-9-]{36}$ && $ns_uid =~ ^[a-f0-9-]{36}$ && $cluster_uid =~ ^[a-f0-9-]{36}$ ]]
[[ $(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}') == "$cluster_uid" ]]
[[ $(kubectl get namespace trg32-nv -o jsonpath='{.metadata.uid}') == "$ns_uid" ]]
[[ $(kubectl get namespace trg31-hc-a -o jsonpath='{.metadata.uid}') == "$(jq -er .config.NamespaceUID "$doc")" ]]
[[ $(jq -er .config.ClusterUID "$doc") == "$cluster_uid" ]]
verify(){
 kubectl -n trg32-nv get pod nv32-bridge -o json | jq -e --arg uid "$bridge_uid" '
 .metadata.uid==$uid and .metadata.deletionTimestamp==null and .status.phase=="Running" and
 .spec.automountServiceAccountToken==false and (.spec.containers|length)==1 and
 (.spec.containers[0].image|endswith("/trg/p1432@sha256:6835027052236d684984b1ebf363e88e4c4f31fafe46fe4862d8a4a2a96433dd")) and
 .status.containerStatuses[0].ready==true and .status.containerStatuses[0].restartCount==0' >/dev/null
}
verify
run=$(jq -er .run "$doc")
pod=$(jq -er .task.pod "$doc")
rs=$(jq -er .task.replicaset "$doc")
[[ $run =~ ^nv32h-0[1-8]-[12]$ && $rs =~ ^target-[a-z0-9]{6,12}$ && $pod =~ ^$rs-[a-z0-9]{5}$ ]]
mkdir -m 700 -- "$dest"
cp "$doc" "$dest/input.json"
coproc CHANNEL { kubectl --request-timeout=40s -n trg32-nv exec -i nv32-bridge -c bridge -- python3 -I -B /program/relay.py run; }
outfd=${CHANNEL[0]}; infd=${CHANNEL[1]}; pid=$CHANNEL_PID
jq -c . "$doc" >&"$infd"
ok=false
n=0
while IFS= read -r -t 25 -u "$outfd" line; do
    if jq -e 'has("get")' >/dev/null <<<"$line"; then
        path=$(jq -er .get <<<"$line")
        case "$path" in
          /api/v1/namespaces/trg31-hc-u/configmaps/"$run" | \
          /api/v1/namespaces/trg31-hc-a/configmaps/trg31-anchor | \
          /api/v1/namespaces/trg31-hc-a/pods/"$pod" | \
          /apis/apps/v1/namespaces/trg31-hc-a/replicasets/"$rs" | \
          /apis/apps/v1/namespaces/trg31-hc-a/deployments/target | \
          /apis/trust.trustgap.io/v1alpha1/namespaces/trg31-hc-a/artifacttrustassessments/assessment) ;;
          *) echo REFUSED_PATH >&2; exit 3 ;;
        esac
        n=$((n+1))
        [[ $n -le 21 ]]
        kubectl --request-timeout=3s get --raw "$path" > "$dest/read-$n.json"
        now=$(date +%s)
        jq -ce --arg path "$path" --argjson now "$now" '{path:$path,object:.,observed:($now*1000000000)}' "$dest/read-$n.json" >&"$infd"
    elif jq -e 'has("event")' >/dev/null <<<"$line"; then
        # The Python producer emits a single compact JSON wrapper. Avoid rounding UTC through jq.
        printf '%s\n' "$line" >> "$dest/relay.jsonl"
    else
        printf '%s\n' "$line" > "$dest/result.json"
        if jq -e '.ready==true or .applied!=null' >/dev/null <<<"$line";then ok=true;fi
        break
    fi
done
wait "$pid"
verify
[[ $ok == true ]]
jq -cer '{ready,applied,trial,quarantine,capable,confirmed_http}' "$dest/result.json"
