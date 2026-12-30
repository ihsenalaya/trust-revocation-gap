"""Emit an internal sh + jq script. Only for the receipt of two matching private backups.

Every DELETE has UID and resourceVersion preconditions. Refuse non-terminal
readers and a change of Pod, ATA or workload. No cluster calls from Python.
"""
import json
import re
import sys


def script(receipt):
    r=receipt
    if not (r["two_equal"] is True and re.fullmatch("[a-z][a-z0-9-]{1,30}[a-z0-9]",r["attempt"])
            and set(r["files"])=={"opening.json","raw.json.gz","result.json"}
            and all(re.fullmatch("[0-9a-f]{64}",v) for v in [r["instance"],r["opening"],*r["files"].values()])):
        raise ValueError("unverified")
    dep,ata=r["uids"] or ["",""]
    source=r["source"] or ""
    if not all(not s or re.fullmatch("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}",s) for s in (dep,ata,source)):
        raise ValueError("identity")
    return "set -eu\nrun=p14-%s\nexpected=%s\nopened=%s\ndep=%s\nata=%s\ncfg=%s\n"%(
        r["attempt"],r["instance"],r["opening"],dep,ata,source)+r'''
ns=trg31-hc-u
sink=trg-q1
hashfield() { jq -j "$1" | sha256sum | cut -d' ' -f1; }
pending=""
record() {
    namespace=$1 kind=$2 name=$3 version=$4 condition=$5
    resource=$kind
    case "$version" in
      /apis/*) group=$(echo "$version" | cut -d/ -f3); resource="$kind.$group";;
    esac
    obj=$(kubectl -n "$namespace" get "$resource" "$name" --ignore-not-found=true -o json)
    test -n "$obj" || return 0
    printf '%s' "$obj" | jq -e --arg run "$run" --arg ns "$namespace" --arg name "$name" \
        --arg dep "$dep" --arg ata "$ata" --arg cfg "$cfg" \
        '(.metadata.name==$name and .metadata.namespace==$ns and (.metadata.uid|test("^[0-9a-f-]{36}$")) and
        (.metadata.resourceVersion|test("^[a-zA-Z0-9._-]+$"))) and ('"$condition"')' >/dev/null || {
        echo "REFUSED $namespace $kind $name"; exit 3; }
    if [ "$namespace/$kind" = "$sink/pods" ]; then
        test "$(printf '%s' "$obj" | hashfield '.metadata.uid')" = "$expected"
    fi
    if [ "$namespace/$kind" = "$sink/configmaps" ]; then
        test "$(printf '%s' "$obj" | hashfield '.data["input.json"]')" = "$opened"
    fi
    body=$(printf '%s' "$obj" | jq -c '{apiVersion:"v1",kind:"DeleteOptions",preconditions:(.metadata|{uid,resourceVersion})}')
    pending="$pending
$version/namespaces/$namespace/$kind/$name $body"
}
for k in n0 n1; do
    record "$ns" pods "$run-$k" /api/v1 '.metadata.labels["trg31.io/p14-observer"]==$run and .spec.containers[0].name=="observe" and (.status.phase=="Succeeded" or .status.phase=="Failed")'
done
record "$sink" pods "$run" /api/v1 '.metadata.labels["trg31.io/p14-sink"]==$run and .spec.serviceAccountName=="q1-collector" and (.status.phase=="Succeeded" or .status.phase=="Failed")'
record "$ns" rolebindings "$run" /apis/rbac.authorization.k8s.io/v1 '.roleRef.name==$run and .subjects[0].name=="q1-collector" and .subjects[0].namespace=="trg-q1"'
record "$ns" roles "$run" /apis/rbac.authorization.k8s.io/v1 'any(.rules[]; (.resourceNames//[])|index("p14-work")!=null)'
record "$ns" deployments p14-work /apis/apps/v1 '(.metadata.uid==$dep or $dep=="") and .spec.template.metadata.labels["trg31.io/attempt"]==$run and .spec.selector.matchLabels["trg31.io/target"]=="p14-work"'
owned='.metadata.labels["trg31.io/manager"]=="controller31" and .metadata.labels["trg31.io/assessment"]==$ata and .metadata.labels["trg31.io/workload"]==$dep and $dep!="" and $ata!=""'
record "$ns" networkpolicies trustgap-quarantine-p14-work /apis/networking.k8s.io/v1 "$owned"
record "$ns" configmaps trg31-decision /api/v1 "$owned"
record "$ns" configmaps trg31-anchor /api/v1 "$owned"
record "$ns" configmaps trustgap-controlled-evidence /api/v1 '(.metadata.uid==$cfg or $cfg=="") and .metadata.labels["trg31.io/attempt"]==$run'
record "$ns" artifacttrustassessments p14-work /apis/trust.trustgap.io/v1alpha1 '(.metadata.uid==$ata or $ata=="") and .metadata.labels["trg31.io/target"]=="p14-work" and .spec.workload.name=="p14-work" and .spec.workload.namespace==$ns'
record "$ns" networkpolicies "$run-deny" /apis/networking.k8s.io/v1 '.spec.podSelector.matchLabels["trg31.io/target"]=="p14-work"'
record "$ns" networkpolicies "$run" /apis/networking.k8s.io/v1 '.spec.podSelector.matchLabels["trg31.io/p14-observer"]==$run'
record "$ns" configmaps "$run" /api/v1 '.immutable and (.data|has("observer.py"))'
record "$sink" services "$run" /api/v1 '.spec.selector["trg31.io/p14-sink"]==$run'
record "$sink" networkpolicies "$run" /apis/networking.k8s.io/v1 '.spec.podSelector.matchLabels["trg31.io/p14-sink"]==$run'
record "$sink" configmaps "$run" /api/v1 '.immutable and (.data|has("collect.py"))'
printf '%s\n' "$pending" | while read -r url body; do
    if [ -n "$url" ]; then
        printf '%s' "$body" | kubectl delete --raw="$url" -f - >/dev/null
        echo "REMOVED $url"
    fi
done
# Foreground observation only. Do not force the termination of an evicted Pod.
deadline=$(( $(date +%s) + 75 ))
while :; do
    remaining=$(( deadline - $(date +%s) ))
    test "$remaining" -gt 0 || { echo "P14_NOT_VACANT $run"; exit 4; }
    pending_pods=$(kubectl --request-timeout="${remaining}s" get --raw="/api/v1/namespaces/$ns/pods?labelSelector=trg31.io%2Fattempt%3D$run")
    count=$(printf '%s' "$pending_pods" | jq -er --arg run "$run" --arg ns "$ns" '
      if .kind=="PodList" and (.items|type)=="array" and (.metadata.continue//"")=="" and
          all(.items[]; .metadata.namespace==$ns and .metadata.labels["trg31.io/attempt"]==$run and
              .metadata.labels["trg31.io/target"]=="p14-work")
      then .items|length else error("unverified Pod list") end')
    if [ "$count" = 0 ]; then
        echo "P14_VACANT $run"
        break
    fi
    sleep 1
done
'''


if __name__=="__main__":
    print(script(json.load(sys.stdin)))

