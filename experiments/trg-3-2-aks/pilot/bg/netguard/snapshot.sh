#!/usr/bin/env bash
# Read only. No get secret, exec, identity request, policy mutation or log tail.
set -euo pipefail
umask 077
stage=$1 ctx=$2 run=$3 reg=$4
[[ $stage =~ ^(before|servers|after|paths|paths-after)$ && -n $ctx ]]
[[ $run =~ ^[a-z][a-z0-9-]{1,28}[a-z0-9]$ && $reg =~ ^trg31[a-z0-9]+\.azurecr\.io$ ]]
test -r pins.json
tmp=$(mktemp -d)
trap 'rm -f -- "$tmp/"*.json; rmdir -- "$tmp"' EXIT
k() { kubectl --context="$ctx" --request-timeout=12s "$@"; }
# Only the number of CCNPs is used. Never export their names, metadata or rules.
k get ciliumclusterwidenetworkpolicies.cilium.io -o json |
 jq -ce 'if (.items|type)=="array" and (.items|length)==0 then {clusterwide:.items} else error("CCNP review") end' > "$tmp/global.json"
for ns in trg31-bg trg31-bg-system; do
  for res in networkpolicies.networking.k8s.io ciliumnetworkpolicies.cilium.io services; do
    k -n "$ns" get "$res" -o json | jq -ce --arg ns "$ns" --arg run "$run" --arg st "$stage" '
      if (.items|type)!="array" or any(.items[];
        .metadata.namespace!=$ns or .metadata.labels["trg31.io/run"]!=$run or .metadata.deletionTimestamp!=null or
        (.kind=="Service" and (($st|startswith("paths")|not) or $ns!="trg31-bg" or
             (.metadata.name|test("^(proxy|backend|blue|green|blue-validation|green-validation)$")|not) or
             .spec.type!="ClusterIP" or ((.spec.externalIPs//[])|length)>0)))
      then error("outside run") else
        [.items[]|{kind,apiVersion,spec,metadata:(.metadata|{namespace,name,uid,labels,generation,resourceVersion})}
          + (if .specs!=null then {specs} else {} end)
          + (if .kind=="Service" then {status:{loadBalancer:(.status.loadBalancer//{})}} else {} end)] end
      ' > "$tmp/$ns-$res.json"
  done
  k -n "$ns" get serviceaccount bg-zero-rights -o json | jq -ce --arg ns "$ns" --arg run "$run" '
    if .metadata.namespace==$ns and .metadata.labels["trg31.io/run"]==$run and
       .metadata.name=="bg-zero-rights" and .metadata.deletionTimestamp==null and
       .automountServiceAccountToken==false and ((.secrets//[])|length)==0 and
       ((.imagePullSecrets//[])|length)==0 and
       (any((.metadata.annotations//{}|keys)[];test("azure|identity";"i"))|not)
    then {kind,automountServiceAccountToken,metadata:(.metadata|{namespace,name,uid,labels,resourceVersion})}
    else error("account") end' > "$tmp/$ns-sa.json"
  k -n "$ns" get pods -o json | jq -ce --arg st "$stage" --arg ns "$ns" --arg run "$run" --arg reg "$reg" --slurpfile pins pins.json '
    $pins[0] as $pin | ($reg+$pin.image) as $image |
    if (.items|type)!="array" or ($st=="before" and (.items|length)!=0) then error("occupancy") else
    [.items[] | .metadata as $m | .spec as $s | $s.containers[0] as $c | .status.containerStatuses[0] as $s0 |
     ($st|startswith("paths")) as $path |
     ($m.name|sub("^(bg-|path-)";"")) as $role |
     (if $path then $pin.substitute elif ($role=="cross" or $role=="sink") then $pin.worker else $pin.client end) as $wire |
     (if $path then "path-" else "bg-" end) as $prefix |
     (if ($role=="load" or $role=="cross") then "trg31-bg-system" else "trg31-bg" end) as $wantns |
     if ($m.name==($prefix+$role) and $ns==$wantns and $m.namespace==$ns and
       ($m.uid|type)=="string" and $m.uid!="" and $m.deletionTimestamp==null and
       (($m.ownerReferences//[])|length)==0 and $m.labels["trg31.io/run"]==$run and
       (if $path then ($role|test("^(blue|green|load|proxy|backend)$")) and
         $m.labels["trg31.io/path-substitute"]=="true" and $m.labels["trg31.io/target"]==$role
        else ($role|test("^(blue|green|witness|sink|cross)$")) and $m.labels["trg31.io/isolation-probe"]==$role end) and
       $s.serviceAccountName=="bg-zero-rights" and $s.automountServiceAccountToken==false and
       ($s.containers|length)==1 and ($s.hostNetwork!=true) and ($s.hostPID!=true) and ($s.hostIPC!=true) and
       ([($s.volumes//[]),($s.initContainers//[]),($s.ephemeralContainers//[]),($s.imagePullSecrets//[]),
         ($c.envFrom//[]),($c.volumeMounts//[]),($c.args//[])]|flatten|length)==0 and $c.lifecycle==null and
       $c.command==["python3","-I","-B","-S","-c",$wire] and $c.image==$image and $c.name=="probe" and
       ($c.env|length)==1 and $c.env[0].name=="SCOPE" and
       ($c.env[0].value|fromjson|.run==$run and .role==$role and
         ((keys - ["role","run","tests","listen","binding","cross","sink"])|length)==0) and
       (.status.containerStatuses|length)==1 and $s0.name=="probe" and
       ($s0.containerID|startswith("containerd://")) and $s0.restartCount==0 and
       ([$image,("docker-pullable://"+$image),($image|split("@")[1])]|index($s0.imageID))!=null)
     then {kind,apiVersion,metadata:($m|{namespace,name,uid,labels,resourceVersion}),spec:$s,
       status:{phase:.status.phase,podIP:.status.podIP,containerStatuses:[$s0|
       {name,containerID,imageID,restartCount,ready,state:{terminated:{exitCode:.state.terminated.exitCode}}}]}}
     else error("Pod image, command, identity or scope") end] end' > "$tmp/$ns-pods.json"
done
if [[ $stage == paths* ]]; then
  k -n trg31-bg get endpointslices.discovery.k8s.io -o json | jq -ce '
    [.items[] | if .metadata.namespace=="trg31-bg" and
       (.metadata.labels["kubernetes.io/service-name"]|test("^(blue|green|proxy|backend|blue-validation|green-validation)$"))
     then {metadata:(.metadata|{namespace,name,uid,labels,ownerReferences,deletionTimestamp}),ports,addressType,
       endpoints:[.endpoints[]|{conditions,targetRef,addresses}]} else error("unexpected slice") end]' > "$tmp/slices.json"
else printf "[]\n" > "$tmp/slices.json"; fi
jq -cs 'add' "$tmp/"*-pods.json > "$tmp/pods.json"
printf "{}\n" > "$tmp/logs.json"
if [[ $stage == *after ]]; then
  jq -e 'length==5 and (map(.metadata.uid)|unique|length)==5' "$tmp/pods.json" >/dev/null
  while read -r ns name uid cid; do
    role=$(printf '%s' "$name" | jq -Rr 'sub("^(path-|bg-)";"")')
    check() {
      k -n "$ns" get pod "$name" -o json | jq -e --arg uid "$uid" --arg cid "$cid" --arg run "$run" '
        .metadata.uid==$uid and .metadata.labels["trg31.io/run"]==$run and .metadata.deletionTimestamp==null
        and .status.containerStatuses[0].containerID==$cid and .status.containerStatuses[0].restartCount==0' >/dev/null
    }
    check
    k -n "$ns" logs "$name" -c probe | jq -cse --arg role "$role" --arg run "$run" '
       if length>0 and all(.[];.run==$run and .role==$role and
          ((keys - ["role","run","event","seq","cycle","dest","port","allow","observed","verdict","start","end",
                    "mono","binding","archive_run","wait_ns","violations","unknown","n","path","ticket","count"])|length)==0)
       then {($role):.} else error("log scope") end' > "$tmp/log-$role.json"
    check
  done < <(jq -r '.[]|[.metadata.namespace,.metadata.name,.metadata.uid,.status.containerStatuses[0].containerID]|@tsv' "$tmp/pods.json")
  jq -cs 'add' "$tmp/"log-*.json > "$tmp/logs.json"
fi
jq -cn --arg stage "$stage" --arg run "$run" --arg reg "$reg" --slurpfile pods "$tmp/pods.json" \
  --slurpfile log "$tmp/logs.json" --slurpfile slices "$tmp/slices.json" --slurpfile global "$tmp/global.json" \
  --slurpfile a "$tmp/trg31-bg-sa.json" --slurpfile b "$tmp/trg31-bg-system-sa.json" \
  --slurpfile na "$tmp/trg31-bg-networkpolicies.networking.k8s.io.json" --slurpfile nb "$tmp/trg31-bg-system-networkpolicies.networking.k8s.io.json" \
  --slurpfile ca "$tmp/trg31-bg-ciliumnetworkpolicies.cilium.io.json" --slurpfile cb "$tmp/trg31-bg-system-ciliumnetworkpolicies.cilium.io.json" \
  --slurpfile sv "$tmp/trg31-bg-services.json" \
  '{stage:$stage,run:$run,registry:$reg,snapshot:($global[0]+{policies:($na[0]+$nb[0]),cilium:($ca[0]+$cb[0]),
      accounts:[$a[0],$b[0]],pods:$pods[0],logs:$log[0],services:$sv[0],slices:$slices[0]})}' > "$tmp/snapshot.json"
tar -C "$tmp" -czf - snapshot.json | base64
