"""Emit, never execute, exact-UID removal of the five probe Pods only."""
import json
from pathlib import Path
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import prepare as p
from audit_probe import objpairs
NAMES=("blue","green","witness","sink","cross")
UUID="[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"


def script(receipt):
    run,ids,hashes=receipt["run"],receipt["uids"],receipt["verified_sha256"]
    p.need(re.fullmatch("[a-z][a-z0-9-]{1,28}[a-z0-9]",run),"run")
    p.need(isinstance(hashes,list) and len(hashes)==2 and re.fullmatch("[0-9a-f]{64}",hashes[0])
         and hashes[0]==hashes[1] and hashes[0]!="0"*64,"both archived readbacks required")
    p.need(set(ids)==set(NAMES) and len(set(ids.values()))==5 and all(re.fullmatch(UUID,v) for v in ids.values()),"probe UIDs")
    calls=[]
    for role in NAMES:
        ns=p.SYS if role=="cross" else p.LAB
        target={"witness":"probe-witness","sink":"backend","cross":"probe-cross"}.get(role,role)
        calls.append("check %s %s %s %s"%(ns,role,target,ids[role]))
    return "set -eu\nrun=%s\npin=%s\nproof=%s\n"%(run,p.PIN,hashes[0])+r'''
pending=""
check() {
    ns=$1 role=$2 target=$3 expected=$4
    name="bg-$role"
    obj=$(kubectl --request-timeout=8s -n "$ns" get pod "$name" --ignore-not-found=true -o json)
    test -n "$obj" || { echo "ABSENT $ns $name"; return 0; }
    printf '%s' "$obj" | jq -e --arg ns "$ns" --arg name "$name" --arg role "$role" \
      --arg expected "$expected" --arg target "$target" --arg run "$run" --arg pin "$pin" '
       .kind=="Pod" and .apiVersion=="v1" and .metadata.uid==$expected and
       .metadata.name==$name and .metadata.namespace==$ns and
       (.metadata.resourceVersion|test("^[a-zA-Z0-9._-]+$")) and
       .metadata.labels["trg31.io/run"]==$run and
       .metadata.labels["trg31.io/target"]==$target and
       .metadata.labels["trg31.io/isolation-probe"]==$role and
       ((.metadata.ownerReferences//[])|length)==0 and
       .spec.serviceAccountName=="bg-zero-rights" and .spec.automountServiceAccountToken==false and
       .spec.restartPolicy=="Never" and (.spec.hostNetwork!=true) and
       ((.spec.initContainers//[])|length)==0 and ((.spec.ephemeralContainers//[])|length)==0 and
       (.spec.containers|length)==1 and .spec.containers[0].name=="probe" and
       (.spec.containers[0].image|test("^trg31[a-z0-9]+[.]azurecr[.]io/")) and
       (.spec.containers[0].image|endswith($pin)) and
       (.status.phase=="Failed" or .status.phase=="Succeeded" or
        (($role=="cross" or $role=="sink") and .status.phase=="Running"))
    ' >/dev/null || { echo "REFUSED $ns $name"; exit 3; }
    body=$(printf '%s' "$obj" | jq -c '{apiVersion:"v1",kind:"DeleteOptions",preconditions:(.metadata|{uid,resourceVersion})}')
    pending="$pending
$ns $name $body"
}
'''+"\n".join(calls)+r'''
echo "EVIDENCE $proof"
printf '%s\n' "$pending" | while read -r ns name body; do
    if test -n "$ns"; then
        printf '%s' "$body" | kubectl --request-timeout=10s delete --raw="/api/v1/namespaces/$ns/pods/$name" -f - >/dev/null || exit 4
        echo "REQUESTED $ns $name"
    fi
done
# No force, selector delete or retry against a possibly replaced Pod.
for pair in trg31-bg/bg-blue trg31-bg/bg-green trg31-bg/bg-witness trg31-bg/bg-sink trg31-bg-system/bg-cross; do
    ns=$(printf '%s' "$pair"|cut -d/ -f1)
    name=$(printf '%s' "$pair"|cut -d/ -f2)
    left=15
    while :; do
        obj=$(kubectl --request-timeout=5s -n "$ns" get pod "$name" --ignore-not-found=true -o name)
        test -n "$obj" || break
        left=$((left-1))
        test "$left" -gt 0 || { echo "NOT_VACANT $pair"; exit 5; }
        sleep 1
    done
    echo "VACANT $pair"
done
'''


if __name__=="__main__":
    print(script(json.loads(sys.stdin.buffer.read(),object_pairs_hook=objpairs)))
