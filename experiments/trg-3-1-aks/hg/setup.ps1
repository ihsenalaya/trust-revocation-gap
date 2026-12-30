param([Parameter(Mandatory)][ValidateSet(5,20,35,50)][int]$From,[switch]$Apply)
$ErrorActionPreference='Stop'
$firstRank=$From
$lastRank=[Math]::Min(60,$From+14)
$tagHD="r"+$From.ToString("00")
$prev="hc"
$prevLast=$From-1
$previousRank=if($From -eq 5){2}else{$From-3}
. "$PSScriptRoot/../infra/control.ps1"
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-q1-19d3b7b"
$ver='2024-10-23'
$wf="$root/providers/Microsoft.Logic/workflows/trg31-hc-guard"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$old="$root/providers/Microsoft.Logic/workflows/trg31-$prev-guard"
$lab=Invoke-LabArm GET $target 2026-03-01
if($lab.tags.campaign -cne $campaign -or $lab.tags.qualification -cne 'power-only-v1' -or
   $lab.properties.powerState.code -ne 'Stopped' -or $lab.properties.provisioningState -ne 'Succeeded'){throw 'target'}
$op=Invoke-LabArm GET "$target/operations/latest" 2026-03-01
if ($op.status -ne 'Succeeded' -or !$op.endTime){throw 'operation'}
$nextStart=([datetime]$op.endTime).ToUniversalTime().AddMinutes(15)
$inventory=Invoke-LabArm GET "$root/resources" 2021-04-01
if($inventory.nextLink){throw 'partial'}
if ($inventory.value.id -notcontains $wf){throw 'existing guard required'}
if ($Apply){
 $start=[datetime]::UtcNow.AddSeconds(60)
 if($start -lt $nextStart){$start=$nextStart}
 $remainder=$start.Ticks % [timespan]::TicksPerSecond
 if($remainder){$start=$start.AddTicks([timespan]::TicksPerSecond-$remainder)}
 $limit=$start.AddMinutes(128)
}else{
 $limit=([datetime](Invoke-LabArm GET $wf 2019-05-01).properties.parameters.limit.value).ToUniversalTime()
 $start=$limit.AddMinutes(-128)
}
if($start -lt $nextStart){throw 'restart time'}
if ($start -lt ([datetime]'2026-12-30T13:38:11Z').ToUniversalTime() -or $limit -gt ([datetime]'2026-12-31T12:00:00Z').ToUniversalTime() -or [datetime]::UtcNow -gt $start.AddMinutes(1)){throw 'P5 bounded session'}
$fmt="yyyy-MM-ddTHH:mm:ssZ"
$guards=Invoke-LabArm GET "$old/runs" 2019-05-01
$before=$guards.value
$cycles=[int](($From-5)/15)
if($guards.nextLink -or $before.Count -ne (4+$cycles) -or @($before|Where-Object {$_.properties.status -eq 'Succeeded'}).Count -ne (2+$cycles) -or @($before|Where-Object {$_.properties.status -in 'Cancelled','Canceled'}).Count -ne 2){throw 'prior guard'}
$jobs=Invoke-LabArm GET "$acct/jobs" $ver
if($jobs.nextLink -or $jobs.value.Count -ne (23+$cycles) -or @($jobs.value|Where-Object {$_.properties.status -notin 'Failed','Completed'}).Count){throw "other session"}
$hf=& "$PSScriptRoot/../hf/review.ps1" -Action Read|ConvertFrom-Json
if (!$hf.complete -or $hf.status -cne 'Completed' -or $hf.output.Count -ne 2 -or $hf.output[0].verdict -cne 'VERIFIED' -or $hf.output[1].credit_420 -ne 0 -or $hf.output[0].verified_arms -ne 2){throw 'control replay'}
$hfProof=[ordered]@{opening=$hf.output[0].opening_sha;result=$hf.output[0].sha;until=([datetime]$hf.output[1].until).ToUniversalTime().ToString($fmt);credit_420=0;verified_arms=2;verdict='VERIFIED'}
$decision=Get-Content "$PSScriptRoot/transition.json" -Raw |ConvertFrom-Json
if(!$decision.evaluated -or $decision.origin -cne $hfProof.result -or $decision.verified -ne 2 -or $decision.future_operator -cne '2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7' -or !$decision.reason){throw 'timing analysis incomplete'}
$guardId="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop"
$base=Get-Content -Raw "$PSScriptRoot/../hc/images.json" | ConvertFrom-Json
$oldGuard=Invoke-LabArm GET $old 2019-05-01
if ($oldGuard.tags.campaign -cne $campaign -or $oldGuard.tags.qualification -cne 'hc' -or $oldGuard.properties.state -cne 'Enabled' -or $oldGuard.properties.parameters.identity.value -ine $guardId -or $oldGuard.properties.parameters.target.value -ine $target -or $oldGuard.identity.type -ne 'UserAssigned'){throw 'guard identity'}
$priorLimit=if($From -eq 5){$hfProof.until}else{([datetime]$before[0].properties.endTime).ToUniversalTime().ToString($fmt)}
if ($From -eq 5){
 $check=& "$PSScriptRoot/../hc/review.ps1" -Action Read|ConvertFrom-Json
}else{
 $check=& "$PSScriptRoot/review.ps1" -Action Read -First $previousRank|ConvertFrom-Json
 $priorLimit=([datetime]$check.output[-1].until).ToUniversalTime().ToString($fmt)
}
$rows=@($check.output | Where-Object { $_.rank -in ($previousRank..$prevLast) -and $_.verdict -ceq "VERIFIED" -and $_.verified_arms -eq 2 })
$summary=@($check.output | Where-Object {$_.verified_ranks -and $_.verdict -ceq "VERIFIED"})
if ($check.status -cne "Completed" -or $rows.Count -ne 3 -or $summary.Count -ne 1 -or $summary[0].verified_arms -ne 6 -or
    $summary[0].first -ne $previousRank -or $summary[0].last -ne $prevLast -or
    ([datetime]$summary[0].until).ToUniversalTime().ToString($fmt) -ne $(if($From -eq 5){"2026-12-30T13:38:11Z"}else{$priorLimit}) -or
    ($rows.rank -join ',') -cne (($previousRank..$prevLast) -join ',')){throw 'antecedent replay required'}
$batchPin=$summary[0].previous
$seed=$rows[-1].sha
if ($seed -cnotmatch '^[a-f0-9]{64}$' -or $batchPin -cnotmatch '^[a-f0-9]{64}$' -or
    ($From -eq 5 -and $batchPin -cne $base.previous)){throw "invalid predecessor"}
$parts=@(for ($i=$firstRank;$i -lt $lastRank;$i++) { "hc/r$($i.ToString('00'))/result.json" })
$keys=@(foreach($relative in $parts){"https://$($twin[0]).blob.core.windows.net/trg-qualification-01/$relative"})
$labels=$oldGuard.tags
$guardFile="$PSScriptRoot/../hd/guard.json"
$body=[IO.File]::ReadAllText($guardFile)|ConvertFrom-Json -AsHashtable
$inventory=Invoke-LabArm GET "$root/resources" 2021-04-01
if($inventory.nextLink){throw 'partial'}
if($Apply){
 if($inventory.value.id -notcontains $acct){
    throw 'missing automation'
 }
 if($inventory.value.id -notcontains $wf -or ([datetime]$oldGuard.properties.parameters.limit.value).ToUniversalTime().ToString($fmt) -cne $priorLimit){throw 'previous guard limit'}
 if($inventory.value.id -contains $wf){
  $null=Invoke-LabArm PUT $wf 2019-05-01 @{location=$region;tags=$labels;identity=@{type='UserAssigned';userAssignedIdentities=@{$guardId=@{}}};properties=@{state='Enabled';definition=$body;parameters=@{first=@{value=$firstRank};seed=@{value=$seed};keys=@{value=$keys};target=@{value=$target};identity=@{value=$guardId};limit=@{value=$limit.ToString($fmt)}}}}
 }
}
$a=Invoke-LabArm GET $acct $ver
if ($a.tags.campaign -cne $campaign -or $a.tags.owner -cne $tags.owner -or $a.tags.qualification -cne 'q1-only' -or $a.location -cne $region -or !$a.identity.principalId -or !$a.properties.disableLocalAuth -or $a.properties.publicNetworkAccess -ne $false){throw 'automation'}
$w=Invoke-LabArm GET $wf 2019-05-01
if ($w.tags.campaign -cne $campaign -or $w.tags.qualification -cne 'hc' -or $w.properties.state -ne 'Enabled' -or $w.properties.parameters.identity.value -ine $guardId -or $w.properties.parameters.target.value -ine $target -or $w.properties.definition.actions.Watch.actions.Wait.inputs.interval.count -ne 60){throw 'guard'}
if($w.properties.parameters.first.value -ne $From -or $w.properties.parameters.seed.value -cne $seed -or (($w.properties.parameters.keys.value -join ';') -cne ($keys -join ';'))){throw 'wrong checkpoints'}
$run=(Invoke-LabArm GET "$wf/runs" 2019-05-01).value
if($run.Count -ne $before.Count -or @($run|Where-Object {$_.properties.status -eq "Running"}).Count){throw 'guard already in use'}
$actions=@('Microsoft.ContainerService/managedClusters/read','Microsoft.ContainerService/managedClusters/start/action','Microsoft.ContainerService/managedClusters/stop/action','Microsoft.KubernetesConfiguration/extensions/read','Microsoft.KubernetesConfiguration/fluxConfigurations/read','Microsoft.KubernetesConfiguration/fluxConfigurations/write')
$observe=@('Microsoft.Logic/workflows/read','Microsoft.Logic/workflows/runs/read','Microsoft.Logic/workflows/runs/actions/repetitions/read')
function Confirm-Scope($scope,$role){
 $pidQ=$a.identity.principalId
 $assignment=New-TrgGuid "$scope/$pidQ/$role"
 $path="$scope/providers/Microsoft.Authorization/roleAssignments/$assignment"

 $item=Invoke-LabArm GET $path 2022-04-01
 if($item.properties.principalId -ine $pidQ -or $item.properties.roleDefinitionId.Split('/')[-1] -ine $role.Split('/')[-1] -or $item.properties.scope -ine $scope){throw 'role mismatch'}
}
function Confirm-Role($scope,$name,$permissions){
 $role="$root/providers/Microsoft.Authorization/roleDefinitions/$(New-TrgGuid "$root/$name")"
 $def=Invoke-LabArm GET $role 2022-04-01
 $per=$def.properties.permissions
 if($def.properties.roleName -cne "$campaign-$name" -or $per.Count -ne 1 -or $per[0].dataActions.Count -or (Compare-Object @($per[0].actions) $permissions)){throw 'role drift'}
 Confirm-Scope $scope $def.id
}
Confirm-Role $target "q1-power-and-flux" $actions
Confirm-Role $wf "q1-safety-reader" $observe
Confirm-Role "$target/providers/Microsoft.KubernetesConfiguration/extensions/trg31-flux" "q1-reconcile-flux" @("Microsoft.KubernetesConfiguration/extensions/write")
Confirm-Role $target "q1-flux-readiness" @("Microsoft.Insights/metrics/read")
$read="/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
foreach($storeName in $twin){
 $scope="$root/providers/Microsoft.Storage/storageAccounts/$storeName/blobServices/default/containers/trg-qualification-01"
 $c=Invoke-LabArm GET $scope 2023-05-01
 if($c.properties.metadata.purpose -ne 'trgq1' -or $c.properties.publicAccess -ne 'None'){throw 'scope'}
 Confirm-Scope $scope $read
}
# Only the already dedicated guard reader can read progress. Bind the next
# 14 (10 for the final session) immutable result paths after the previous run has ended.
if($keys.Count){
 $actor=(Invoke-LabArm GET $guardId 2023-01-31).properties.principalId
 if(!$actor){throw 'stop identity'}
 $scope="$root/providers/Microsoft.Storage/storageAccounts/$($twin[0])/blobServices/default/containers/trg-qualification-01"
 $attr='@Resource[Microsoft.Storage/storageAccounts/blobServices/containers/blobs:path]'
 $paths=@(foreach($part in $parts){"($attr StringEquals '$part')"}) -join ' OR '
 $condition="((ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'} AND NOT SubOperationMatches{'Blob.List'}) AND ($paths))"
 $id=New-TrgGuid "$campaign/hc-guard/$($base.previous)"
 $ra="$scope/providers/Microsoft.Authorization/roleAssignments/$id"
 $binding=(Invoke-LabArm GET $ra 2022-04-01).properties
 if($binding.principalId -ine $actor -or $binding.scope -ine $scope -or $binding.roleDefinitionId -ine $read -or $binding.conditionVersion -ne '2.0'){throw 'guard not owned'}
 if($Apply -and $binding.condition -cne $condition){
   $fromOld=if($From -eq 5){2}else{$From-15}
   $priorPaths=@(for ($i=$fromOld;$i -lt $prevLast;$i++) { "($attr StringEquals 'hc/r$($i.ToString('00'))/result.json')" }) -join ' OR '
   if($binding.condition -cne $condition.Replace($paths,$priorPaths)){throw 'unrecognized guard condition'}
   $null=Invoke-LabArm PUT $ra 2022-04-01 @{properties=@{principalId=$actor;roleDefinitionId=$read;principalType='ServicePrincipal';conditionVersion='2.0';condition=$condition}}
 }
 $granted=(Invoke-LabArm GET $ra 2022-04-01).properties
 if($granted.principalId -ine $actor -or $granted.scope -ine $scope -or $granted.roleDefinitionId -ine $read -or $granted.condition -cne $condition -or $granted.conditionVersion -ne '2.0'){throw 'checkpoint binding'}
}
$history=@(foreach($prior in $before){@{name=[string]$prior.name;status=$prior.properties.status;version=[string]$prior.properties.workflow.id.Split('/')[-1]}})
@{hf=$hfProof;history=$history;previousBatchPin=$batchPin;previous=$seed;priorLimit=$priorLimit;first=$From;last=$lastRank;at=[datetime]::UtcNow.ToString("o");start=$start.ToString($fmt);limit=$limit.ToString($fmt);target=$lab.properties.powerState.code;guard='not-triggered';workflow_read=$true;aks_scope=$true;storage_read=2;principals='control-only'}|ConvertTo-Json -Compress
