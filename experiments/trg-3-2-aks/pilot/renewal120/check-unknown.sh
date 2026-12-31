# Continuation after an interrupted grant only. All deployments pinned by UID and full spec.
stage=resume-check
jq -e --arg r "$run" '.incident=={run:$r,stage:"source-grant",exit:3} and .trial=="renewal120-b01" and
 .incident_sha256=="a0058d952728ef5aed6efece0eca931bb8f944c333b705ca02de102babd606d4"' resume-input.json >/dev/null
cp resume-input.json "$work/"
jq -ce '.staged' resume-input.json > "$work/staged.json"
for role in client controller observer source target-b webhook witness;do
 space=$(jq -er --arg n "$role" '.deployed[$n].ns' prefix.json)
 k -n "$space" get deployment "$role" -o json |jq -ce --arg role "$role" --slurpfile p prefix.json --slurpfile s "$work/staged.json" '
   ($s[0].deployments[]|select(.name==$role)) as $old|
   $p[0].deployed[$role] as $orig|
   (if (["source","webhook","controller"]|index($role))!=null then 1 else 0 end) as $live|
   select(.metadata.uid==$old.uid and $old.uid==$orig.uid and .metadata.deletionTimestamp==null and
     .metadata.generation==($old.generation+$live) and (.spec|.replicas=0)==$orig.spec and
     .spec.replicas==$live and (.status.replicas//0)==$live and (.status.readyReplicas//0)==$live and
     .metadata.labels["trg32.io/pilot"]==(if $role=="target-b" then $p[0].scope else "trg32-pilot-c-02" end))|
   $old' > "$work/placed-$role.json"
done
sys get pods -o json |jq -e --slurpfile c "$cfg" --arg node "$node" '
 ([.items[].metadata.labels["app.kubernetes.io/name"]]|sort)==["controller","source","webhook"] and
 all(.items[]; .metadata.labels["app.kubernetes.io/name"] as $r|
 .metadata.deletionTimestamp==null and .spec.nodeName==$node and (.spec.containers|length)==1 and
 .spec.containers[0].image==$c[0].images[$r] and .status.containerStatuses[0].ready==true and
 .status.containerStatuses[0].restartCount==0 and
 (.status.containerStatuses[0].imageID|split("@")|last)==($c[0].images[$r]|split("@")|last))' >/dev/null
unknown(){
 local j a d
 j=$(sys get cm "$run" -o json)
 d=$(pro get cm trg31-decision-b -o json)
 a=$(pro get cm trg31-anchor-b -o json)
 jq -ce --argjson d "$d" --argjson a "$a" --slurpfile i "$inv" --slurpfile c "$cfg" '
   . as $j|(.data.record|fromjson) as $v|
   select(.metadata.uid==$i[0].journal_uid and .data.record==$a.data.record and (.data.signature|length)==88 and
   $v.Generation==1 and $v.Version==0 and $v.State=="Unknown" and $v.Binding.Backend=="C" and
   $v.Binding.WorkloadUID==$i[0].workload_uid and $v.Binding.AssessmentUID==$i[0].assessment_uid and
   $v.Binding.Image==$c[0].images.probe and
   all([$j,$a,$d][];.metadata.deletionTimestamp==null and (.metadata.uid|length)==36) and
   ($d.data|.generation=="1" and .operational=="applied" and .state=="Unknown" and .backend=="C" and
     .workloadUID==$i[0].workload_uid and .assessmentUID==$i[0].assessment_uid and .image==$c[0].images.probe))|
   [$j,$a,$d]|map({uid:.metadata.uid,rv:.metadata.resourceVersion,data})' <<<"$j"
}
unknown > "$work/unknown.json"
pro get artifacttrustassessments.trust.trustgap.io assessment-b -o json|jq -e --slurpfile p prefix.json '
 .metadata.uid==$p[0].inventory.assessment_uid and .metadata.generation==1 and .metadata.deletionTimestamp==null and
 .spec==$p[0].ata and .status.trustState=="Unknown"' >/dev/null
