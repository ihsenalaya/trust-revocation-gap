#!/bin/bash
# Qualification at the leaf cgroup only. Never mounts the host FS.
set -euo pipefail
ns=trg31-hc-a
pod=${1:?trial id}
node=${2:?worker}
registry=${3:?registry}
test "${KUBE_SYSTEM_UID:?}" = "$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')"
[[ $pod =~ ^trg32-leaf-[ab]-[0-9][0-9]$ && $registry =~ ^[a-z0-9]+\.azurecr\.io$ && $node =~ ^[a-zA-Z0-9.-]+$ ]]
digest=sha256:274387fad0b244d38f8e1c7efdc4a6bbcf5d83dfbc7f522fdc3dc5522824b02c
action=${4:-dry}
kubectl get node "$node" -o json | jq -e --arg uid "${NODE_UID:?}" --arg boot "${BOOT_ID:?}" '
.metadata.uid==$uid and .status.nodeInfo.bootID==$boot and .status.nodeInfo.architecture=="amd64" and
any(.status.conditions[]; .type=="Ready" and .status=="True") and
all(.status.conditions[]|select(.type|endswith("Pressure"));.status=="False")' >/dev/null
kubectl -n "$ns" get pod "$pod" -o name --ignore-not-found | (! grep .)
if [[ $action == execute ]]; then
 kubectl -n trg-q1 get pods -o json | jq -e 'all(.items[]; (.status.phase=="Succeeded" or .status.phase=="Failed") or all(.spec.volumes[]?; .persistentVolumeClaim.claimName!="q1-evidence"))' >/dev/null
else
 [[ $action == dry ]]
fi
cat > leaf.yaml <<EOF
apiVersion: v1
kind: Pod
metadata:
  namespace: $ns
  name: $pod
  labels:
    trg32.io/test: $pod
spec:
  nodeName: $node
  restartPolicy: Never
  activeDeadlineSeconds: 60
  enableServiceLinks: false
  automountServiceAccountToken: false
  containers:
  - name: leaf
    image: $registry/trg/leaf@$digest
    env:
    - {name: RUN, value: $pod}
    - name: POD_UID
      valueFrom: {fieldRef: {fieldPath: metadata.uid}}
    - name: NS
      valueFrom: {fieldRef: {fieldPath: metadata.namespace}}
    resources:
      requests: {cpu: 20m, memory: 24Mi}
      limits: {cpu: 200m, memory: 64Mi}
    securityContext:
      seccompProfile: {type: RuntimeDefault}
      readOnlyRootFilesystem: true
      runAsUser: 0
      privileged: false
      allowPrivilegeEscalation: false
      capabilities:
        drop: ['ALL']
        add: [BPF, NET_ADMIN]
EOF
kubectl create --dry-run=server -f leaf.yaml -o json |jq -e '.spec| (.containers|length)==1 and ((.volumes//[])|length)==0 and .automountServiceAccountToken==false and .containers[0].securityContext.privileged==false' >/dev/null
if [[ $action == dry ]]; then echo dry-only; exit; fi
uid=$(kubectl create -f leaf.yaml -o jsonpath='{.metadata.uid}')
for i in {1..39}; do
 p=$(kubectl -n "$ns" get pod "$pod" -o json)
 phase=$(jq -r '.status.phase' <<<"$p")
 if [[ $phase == Succeeded || $phase == Failed ]]; then break; fi
 sleep 2
done
[[ $phase == Succeeded || $phase == Failed ]]
jq -e --arg uid "$uid" --arg digest "$digest" '.metadata.uid==$uid and .status.containerStatuses[0].restartCount==0 and (.status.containerStatuses[0].imageID|endswith($digest))' <<<"$p" >/dev/null
log=$(kubectl logs -n "$ns" "$pod" -c leaf)
jq -nce --argjson p "$p" --argjson log "$log" 'select($log.pod==$p.metadata.uid and $log.run==$p.metadata.name) |
{receipt:$log,identity:($p|{uid:.metadata.uid,worker:.spec.nodeName,runtime:.status.containerStatuses[0].containerID,image:.status.containerStatuses[0].imageID,phase:.status.phase,finished:.status.containerStatuses[0].state.terminated.finishedAt})}'
