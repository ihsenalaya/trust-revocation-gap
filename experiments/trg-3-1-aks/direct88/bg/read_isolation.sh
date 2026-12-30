#!/bin/sh
# Inspect only the two prepared namespaces. No Pod execution, manifests, RBAC
# changes, identity requests, secrets or traffic. Run in the pinned AKS context.
set -eu
run=$1
printf '%s\n' "$run" | grep -Eq '^[a-z][a-z0-9-]{1,28}[a-z0-9]$' || exit 3
for ns in trg31-bg trg31-bg-system; do
    nsdoc=$(kubectl --request-timeout=8s get namespace "$ns" -o json)
    printf '%s' "$nsdoc" | jq -ce --arg run "$run" --arg ns "$ns" '
      if .metadata.labels["trg31.io/run"]==$run and .metadata.name==$ns and
         (.metadata.deletionTimestamp==null) and .status.phase=="Active"
      then {namespace:$ns,enforce:(.metadata.labels["pod-security.kubernetes.io/enforce"] // "unspecified")}
      else error("namespace scope") end'
    np=$(kubectl --request-timeout=8s -n "$ns" get networkpolicies.networking.k8s.io -o json)
    printf '%s' "$np" | jq -ce --arg ns "$ns" --arg run "$run" '
      [.items[]|select(.metadata.name=="bg-default-deny" and
       .metadata.namespace==$ns and .metadata.labels["trg31.io/run"]==$run and
       .metadata.deletionTimestamp==null and .spec.podSelector=={} and
       (.spec.policyTypes|sort)==["Egress","Ingress"] and
       ((.spec.ingress//[])|length)==0 and ((.spec.egress//[])|length)==0)] as $deny |
       if ($deny|length)==1 then
       {np_count:(.items|length),unowned_np:([.items[]|select(.metadata.labels["trg31.io/run"]!=$run)]|length),
       probe_np:([.items[]|select(.metadata.name|startswith("bg-probe-"))]|length)}
       else error("default deny missing") end'
    svc=$(kubectl --request-timeout=8s -n "$ns" get services -o json)
    printf '%s' "$svc" | jq -ce '
      {services:(.items|length),external_services:([.items[]|select(.spec.type!="ClusterIP" or
       .spec.externalName!=null or ((.spec.externalIPs//[])|length)>0 or
       ((.status.loadBalancer.ingress//[])|length)>0)]|length)}'
    sa=$(kubectl --request-timeout=8s -n "$ns" get serviceaccounts -o json)
    printf '%s' "$sa" | jq -ce '
       {sa_count:(.items|length),sa_identity_annotations:([.items[]|select(
        any((.metadata.annotations//{}|keys)[];test("azure|identity";"i")))]|length),
        bound_pull_or_token_secrets:([.items[]|select(
         ((.secrets//[])|length)>0 or ((.imagePullSecrets//[])|length)>0)]|length)}'
    pods=$(kubectl --request-timeout=8s -n "$ns" get pods -o json)
    printf '%s' "$pods" | jq -ce '
       {pods:(.items|length),host_access:([.items[]|select(.spec.hostNetwork or .spec.hostPID or
        .spec.hostIPC or any((.spec.volumes//[])[];.hostPath!=null))]|length),
        projected_identity:([.items[]|select(.metadata.labels["azure.workload.identity/use"]=="true" or
        any(.spec.containers[];any((.env//[])[];.name|startswith("AZURE_"))))]|length)}'
    if cnp=$(kubectl --request-timeout=8s -n "$ns" get ciliumnetworkpolicies.cilium.io -o json 2>/dev/null); then
        printf '%s' "$cnp"|jq -ce '{cnp:(.items|length)}'
    else
        echo '{"cnp":null}'
    fi
done
# This summary has no positive authorization semantics.
echo '{"activation":false,"unchecked":["host","world","effective_api_egress","secret_inventory","inherited_rights","cluster_policies","signatures","runtime"]}'
