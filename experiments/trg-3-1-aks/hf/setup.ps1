# One isolated pair. Reuse the existing stopped cluster, control identity and stop workflow.
param([switch]$Apply,[switch]$CheckOnly)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/../infra/control.ps1"
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-q1-19d3b7b"
$ver='2024-10-23'
$wf="$root/providers/Microsoft.Logic/workflows/trg31-hc-guard"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$lab=Invoke-LabArm GET $target 2026-03-01
if($lab.tags.campaign -cne $campaign -or $lab.tags.qualification -cne 'power-only-v1' -or
   $lab.properties.powerState.code -ne 'Stopped' -or $lab.properties.provisioningState -ne 'Succeeded'){throw 'target'}
$op=Invoke-LabArm GET "$target/operations/latest" 2026-03-01
if ($op.status -ne 'Succeeded' -or !$op.endTime){throw 'operation'}
$nextStart=([datetime]$op.endTime).ToUniversalTime().AddMinutes(15)
$fmt="yyyy-MM-ddTHH:mm:ssZ"
$inputs=Get-Content -Raw "$PSScriptRoot/images.json" | ConvertFrom-Json
$seed=$inputs.previous
if($inputs.first -ne 1 -or $inputs.last -ne 1 -or $seed -cne '074155c3b2c418cb0f7110a46e9153d97064860e86c314b760ccaf3eb75aad18'){throw "pair scope"}
$expected='2026-12-30T13:38:11Z'
$guardId="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop"
$old=Invoke-LabArm GET $wf 2019-05-01
if($old.tags.campaign -cne $campaign -or $old.tags.owner -cne $tags.owner -or $old.tags.qualification -cne 'hc' -or
   $old.properties.state -cne 'Enabled' -or $old.properties.parameters.identity.value -ine $guardId -or
   $old.properties.parameters.target.value -ine $target -or $old.identity.type -cne 'UserAssigned' -or
   $old.properties.definition.actions.Watch.actions.Wait.inputs.interval.count -ne 60){throw 'workflow identity'}
$runs=Invoke-LabArm GET "$wf/runs" 2019-05-01
$allowed=if($CheckOnly){@('Succeeded','Running','Cancelled','Canceled')}else{@('Succeeded','Cancelled','Canceled')}
if($runs.nextLink -or $runs.value.Count -ne 2 -or @($runs.value|Where-Object {$_.properties.status -notin $allowed}).Count -or
   @($runs.value|Where-Object {$_.properties.status -eq 'Succeeded'}).Count -lt 1){throw 'previous guard active'}
$review=& "$PSScriptRoot/../hc/review.ps1" -Action Read|ConvertFrom-Json
$proof=$review.output[-1]
if($review.status -cne 'Completed' -or $proof.verdict -cne 'VERIFIED' -or $proof.verified_arms -ne 6 -or
   $proof.previous -cne '7a8b08dac5c7984dffa598dcbb3af992f84b97e670fc3d20051df46a5439811a' -or $review.output[-2].sha -cne $seed -or
   ([datetime]$proof.until).ToUniversalTime().ToString($fmt) -ne $expected){throw 'previous verification'}
$g=$old.properties.parameters
if($Apply -or $CheckOnly){
 $priorLimit=([datetime]$g.limit.value).ToUniversalTime().ToString($fmt)
 if($priorLimit -cne '2026-12-30T14:19:19Z' -or $g.seed.value -cne $seed -or $g.keys.value.Count){throw 'workflow predecessor'}
 $jobs=Invoke-LabArm GET "$acct/jobs" $ver
 if($jobs.nextLink -or $jobs.value.Count -ne 21 -or @($jobs.value|Where-Object {$_.properties.status -notin 'Failed','Completed'}).Count){throw 'other session'}
 $previousHF=@($jobs.value|Where-Object {$_.properties.runbook.name -eq 'hf-once'})
 if($previousHF.Count -ne 2 -or @($previousHF|Where-Object {$_.properties.status -ne 'Failed'}).Count){throw 'unexpected prior jobs'}
 $start=[datetime]::UtcNow
 if($start -lt $nextStart){$start=$nextStart}
 $remainder=$start.Ticks % [timespan]::TicksPerSecond
 if($remainder){$start=$start.AddTicks([timespan]::TicksPerSecond-$remainder)}
 $limit=$start.AddMinutes(36)
 if ($limit -gt ([datetime]'2026-12-31T12:00:00Z').ToUniversalTime()){throw 'window'}
 # All previous runs are terminal. Preserve the definition and the stop identity.
 $g.limit.value=$limit.ToString($fmt)
 $g.seed.value=$seed
 $g.keys.value=@()
 $definition=[IO.File]::ReadAllText("$PSScriptRoot/../hc/guard.json")|ConvertFrom-Json -AsHashtable
 if($Apply){$null=Invoke-LabArm PUT $wf 2019-05-01 @{location=$region;tags=$old.tags;identity=@{type='UserAssigned';userAssignedIdentities=@{$guardId=@{}}};properties=@{state='Enabled';definition=$definition;parameters=$g}}}
}
$w=Invoke-LabArm GET $wf 2019-05-01
if(!$CheckOnly){$limit=([datetime]$w.properties.parameters.limit.value).ToUniversalTime()}
$start=$limit.AddMinutes(-36)
if($start -lt $nextStart -or $start -lt ([datetime]$expected).ToUniversalTime() -or [datetime]::UtcNow -gt $start.AddMinutes(3) -or
   $limit -gt ([datetime]'2026-12-31T12:00:00Z').ToUniversalTime() -or
   $w.properties.parameters.seed.value -cne $seed -or $w.properties.parameters.keys.value.Count -ne 0){throw 'window binding'}
$a=Invoke-LabArm GET $acct $ver
if ($a.tags.campaign -cne $campaign -or $a.tags.owner -cne $tags.owner -or $a.tags.qualification -cne 'q1-only' -or $a.location -cne $region -or !$a.identity.principalId -or !$a.properties.disableLocalAuth -or $a.properties.publicNetworkAccess -ne $false){throw 'automation'}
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
@{previousBatchPin=$proof.previous;previous=$seed;priorLimit=$expected;first=1;last=1;at=[datetime]::UtcNow.ToString("o");start=$start.ToString($fmt);limit=$limit.ToString($fmt);target=$lab.properties.powerState.code;guard='not-triggered';workflow_read=$true;aks_scope=$true;storage_read=2;principals='control-only'}|ConvertTo-Json -Compress
