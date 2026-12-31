#!/bin/bash
# Non-mutating, prior to ANY reservation. Requires the C08 files in the CWD.
set -euo pipefail
shopt -s inherit_errexit
set +x
umask 077
for f in check.sh settings.json inventory.json basis.json 10-rights.json; do
  [[ -s $f && ! -L $f ]]
done
while read -r hash file; do
  actual=$(sha256sum "$file")
  [[ "$hash" == "${actual%% *}" ]]
done <<'REF'
99d899770b29ea19546c0a8c38f4f908e931bf39c2d251e862d3d9aa28af9998  check.sh
f98243885a17e5edee73bac66e10b6b52e583b9e0faad3d0e6bdc7b63739e81c  settings.json
f3a4ae3f9ca6617335fbc05741dcf86fd94f8bff59aac55dc36749d29775adca  inventory.json
507d3b92592b89804934ed4b32b8df98a7c24d28e4dcf381392d57fa3eb19b6b  basis.json
8495b09749ef56210eb1b41788e338f9b589a2862ea0cca88b86ae52df334c36  10-rights.json
REF
[[ -n $KUBE_SYSTEM_UID ]]
prior=$(bash check.sh)
jq -e --slurpfile i inventory.json --slurpfile b basis.json '
  .kind=="prefix-32-quiesced-v1" and .inventory==$i[0] and .journal==$b[0].journal and
  .local==$b[0].local and .ata.uid==$b[0].ata.uid and (.deployments|length)==7 and
  (.probes|length)==3 and (.journal.data.record|fromjson|.State=="REVOKED" and .Generation==197)' <<<"$prior" >/dev/null
k(){ kubectl --request-timeout=16s "$@"; }
absent(){
  local got
  got=$(k -n "$1" get "$2" "$3" --ignore-not-found -o name)
  [[ -z $got ]]
}
for ns in trg31-system trg31-protected trg31-controls;do
  absent "$ns" cm trg31-probes-b
  k -n "$ns" get roles.rbac.authorization.k8s.io,rolebindings.rbac.authorization.k8s.io -o json |
    jq -e --arg ns "$ns" --slurpfile grants 10-rights.json '
      [ $grants[0].items[] | select(.metadata.namespace==$ns) | [.kind,.metadata.name] ] as $names |
      all(.items[]; [.kind,.metadata.name] as $key | ($names|index($key))==null)' >/dev/null
done
absent trg31-protected cm trg31-anchor-b
absent trg31-protected cm trg31-decision-b
absent trg31-protected deployment target-b
absent trg31-protected artifacttrustassessments.trust.trustgap.io assessment-b
absent trg31-system cm trg32-pilot-c-09
k -n trg31-protected get cm trustgap-controlled-evidence -o json |
  jq -e --slurpfile c settings.json '
  .immutable==true and .metadata.deletionTimestamp==null and (.metadata.ownerReferences//[]|length)==0 and
  .data=={baseURL:"http://source.trg31-system.svc:8080",trustedPublicKeyB64:$c[0].signer_public}' >/dev/null
# Require identical projection after all vacancy checks.
again=$(bash check.sh)
[[ $again == "$prior" ]]
printf '%s\n' "$prior"
