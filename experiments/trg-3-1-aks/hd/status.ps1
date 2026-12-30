param([Parameter(Mandatory)][ValidateSet(5,20,35,50)][int]$From)
$segment='r'+$From.ToString('00')
. "$PSScriptRoot/../infra/control.ps1"
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-q1-19d3b7b"
$ver='2024-10-23'
$wf="$root/providers/Microsoft.Logic/workflows/trg31-hd-$segment-guard"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$cl=Invoke-LabArm GET $target 2026-03-01
if($cl.tags.campaign -cne $campaign -or $cl.tags.qualification -cne 'power-only-v1'){throw 'ownership'}
$watch=Invoke-LabArm GET "$wf/runs" 2019-05-01
$sch=Invoke-LabArm GET "$acct/schedules" $ver
$j=Invoke-LabArm GET "$acct/jobs" $ver
if($watch.nextLink -or $j.nextLink -or $sch.nextLink){throw 'partial'}
$events=@(foreach($row in $j.value){
 if($row.properties.runbook.name -notin 'q1-once-v2','q1-once-v4','q1-once-v5','q1-once-v6','q1-once-v7','q1-once-v8','q1-once-v8b','q1-once-v9','p2a01-once','p2a02-once','p2c01-once','ap201-once','ap202-once','ap202-once-b','p5q-once','hq01-once','h31-once','hc-once','hc-once-b','hd-r05-once','hd-r20-once','hd-r35-once','hd-r50-once' -or !$row.id.StartsWith("$acct/jobs/",[StringComparison]::OrdinalIgnoreCase)){throw 'unrelated'}
 if($row.properties.runbook.name -ne "hd-$segment-once"){continue}
 $job=$row.id
 $r=Invoke-WebRequest -Headers $hdr -Uri "https://management.azure.com$job/output?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
 $raw=if ($r.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($r.Content)}else{[string]$r.Content}
 $items=@($raw -split "\n" | Where-Object {$_ -match '^TRGQ \{' -and $_ -notmatch 'https?://|/subscriptions|authorization|token|Bearer '} |ForEach-Object {$_.Substring(5)|ConvertFrom-Json})
 [ordered]@{start=$row.properties.startTime;status=$row.properties.status;end=$row.properties.endTime;lines=$items}
})
$ext=(Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/extensions" 2025-03-01).value[0]
$cf=(Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations" 2025-04-01).value|Where-Object name -eq 'trg31-hc-read'
[ordered]@{utc=[datetime]::UtcNow.ToString('o');power=$cl.properties.powerState.code;operation=$cl.properties.provisioningState;guard=$watch.value[0].properties.status
 schedule=($sch.value|Where-Object name -eq "hd-$segment-20261230").properties.nextRun;flux=$ext.properties.provisioningState;config=$cf.properties.provisioningState;health=$cf.properties.complianceState;jobs=$events}|ConvertTo-Json -Compress -Depth 7
