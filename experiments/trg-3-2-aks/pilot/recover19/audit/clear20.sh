#!/usr/bin/env bash
# C20 only. The original maintenance process expired before the permit step.
set -euo pipefail
test "$(sha256sum SHA256SUMS|cut -d' ' -f1)" = 472508e0e607f5e27deb5f54cca56488e4ce52ecbe4076de29e4fcd13e015ec3
test "$(sha256sum access.sh |cut -d' ' -f1)" = e5abcb6c81692c70b349e66d67485eb0d74feed7a85766ce02288b5015247ac1
test "$COPY_A_SHA256" = 440f9323f088f64621dd0d2836ad3f3935de980a34f67609a3d3cd457bad28b8
test "$(sha256sum inventory20.json|cut -d' ' -f1)" = 5476b21764a77a6667eca720eb0d56e3ec51d5f56e1d9ebee8a4af5b918a630d
# Run only the existing read-only preconditions before the original exec.
awk '/^cfg=settings.json;inv=inventory.json;receipt=/{on=1}
 /^clear=/{exit}
 on{sub(/\.status.containerStatuses\[0\].state.running!=null and/,".status.phase==\"Failed\" and .spec.restartPolicy==\"Never\" and .status.containerStatuses[0].state.terminated.exitCode==143 and .status.containerStatuses[0].state.terminated.startedAt==\"2026-12-31T17:34:07Z\" and .status.containerStatuses[0].state.terminated.finishedAt==\"2026-12-31T17:49:06Z\" and");print}' access.sh >pre
test "$(grep -c 'finishedAt' pre)" = 1
source pre
[[ "$run" == trg32-pilot-c-20 ]]
name="$run-clear"
jq -e --arg hold "$retire" '.hold.uid==$hold and .hold.phase=="Failed" and .probe.retained_inventory_verified' inventory20.json >/dev/null
# Fresh, unprivileged instance of the same scoped checker. No cgroup, gate or BPF mount.
sys get pod "$run-retire" -o json |jq -ce --arg uid "$retire" --arg name "$name" --arg p "$uid" --arg ns "$ns" --arg run "$run" '
 select(.metadata.uid==$uid and .spec.automountServiceAccountToken==true) |
 {apiVersion:"v1",kind:"Pod",metadata:{name:$name,namespace:"trg31-system",labels:{"trg32.io/pilot":$run}},
 spec:{serviceAccountName:"retire",automountServiceAccountToken:true,activeDeadlineSeconds:60,
 terminationGracePeriodSeconds:2,restartPolicy:"Never",nodeSelector:{"kubernetes.io/hostname":.spec.nodeName},
 securityContext:{seccompProfile:{type:"RuntimeDefault"}},
 volumes:[.spec.volumes[]|select(.name=="auth")|.hostPath.type="Directory"],
 containers:[.spec.containers[0]|{name:"retire",image,env,resources,imagePullPolicy:"IfNotPresent",
 args:["clear-permit",$p,$ns],securityContext:{runAsUser:0,runAsNonRoot:false,readOnlyRootFilesystem:true,
 allowPrivilegeEscalation:false,capabilities:{drop:["ALL"]}},volumeMounts:[.volumeMounts[]|select(.name=="auth")]}]}}' >clear.json
sys create --dry-run=server -f clear.json -o name >/dev/null
new=$(sys create -f clear.json -o jsonpath='{.metadata.uid}')
[[ $new =~ ^[0-9a-f-]{36}$ ]]
sys wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$name" --timeout=50s >/dev/null
obj=$(sys get pod "$name" -o json)
rv=$(jq -er --arg new "$new" --arg node "$node" --slurpfile c clear.json '
 select(.metadata.uid==$new and .metadata.deletionTimestamp==null and .spec.nodeName==$node and .spec.serviceAccountName=="retire"
 and (.spec.containers|length)==1 and .spec.containers[0].args==$c[0].spec.containers[0].args and .status.containerStatuses[0].restartCount==0
 and .status.containerStatuses[0].state.terminated.exitCode==0 and
 (.status.containerStatuses[0].imageID|split("@")|last)==($c[0].spec.containers[0].image|split("@")|last))|.metadata.resourceVersion' <<<"$obj")
[[ $(sys logs "$name" -c retire) == trg32-permit-cleared ]]
live
jq -nc --arg uid "$new" --arg rv "$rv" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid,resourceVersion:$rv}}' |
 k delete --raw="/api/v1/namespaces/trg31-system/pods/$name" -f - >/dev/null
sys wait --for=delete "pod/$name" --timeout=30s >/dev/null
echo "trg32-permit-cleared:$run"
