param([switch]$Apply)
. "$PSScriptRoot/../infra/control.ps1"
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-q1-19d3b7b"
$ver='2024-10-23'
$wf="$root/providers/Microsoft.Logic/workflows/trg31-h31-guard"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$old="$root/providers/Microsoft.Logic/workflows/trg31-hq01-guard"
$lab=Invoke-LabArm GET $target 2026-03-01
if($lab.tags.campaign -cne $campaign -or $lab.tags.qualification -cne 'power-only-v1' -or
   $lab.properties.powerState.code -ne 'Stopped' -or $lab.properties.provisioningState -ne 'Succeeded'){throw 'target'}
$op=Invoke-LabArm GET "$target/operations/latest" 2026-03-01
if ($op.status -ne 'Succeeded' -or !$op.endTime){throw 'operation'}
$first=([datetime]$op.endTime).ToUniversalTime().AddMinutes(31)
if ($Apply){
 $start=[datetime]::UtcNow.AddSeconds(153)
 if($start -lt $first){$start=$first}
 $start=$start.AddTicks(-($start.Ticks % [timespan]::TicksPerSecond))
 $limit=$start.AddMinutes(26)
}else{
 $limit=([datetime](Invoke-LabArm GET $wf 2019-05-01).properties.parameters.limit.value).ToUniversalTime()
 $start=$limit.AddMinutes(-26)
}
if($start -lt $first){throw 'restart time'}
if ($start -lt ([datetime]'2026-12-30T11:59:44Z').ToUniversalTime() -or $limit -gt ([datetime]'2026-12-30T14:00:00Z').ToUniversalTime() -or [datetime]::UtcNow -gt $start.AddMinutes(1)){throw 'P5 bounded session'}
$fmt="yyyy-MM-ddTHH:mm:ssZ"
$before=(Invoke-LabArm GET "$old/runs" 2019-05-01).value
if($before.Count -ne 1 -or $before[0].properties.status -ne 'Cancelled'){throw 'prior guard'}
$guardId="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop"
$labels=@{owner=$tags.owner;campaign=$campaign;qualification='h31';expiry=$tags.expiry}
$guardFile="$PSScriptRoot/guard.json"
$body=[IO.File]::ReadAllText($guardFile)|ConvertFrom-Json -AsHashtable
$inventory=Invoke-LabArm GET "$root/resources" 2021-04-01
if($inventory.nextLink){throw 'partial'}
if($Apply){
 if($inventory.value.id -notcontains $acct){
    throw 'missing automation'
 }
 if($inventory.value.id -notcontains $wf){
  $null=Invoke-LabArm PUT $wf 2019-05-01 @{location=$region;tags=$labels;identity=@{type='UserAssigned';userAssignedIdentities=@{$guardId=@{}}};properties=@{state='Enabled';definition=$body;parameters=@{target=@{value=$target};identity=@{value=$guardId};limit=@{value=$limit.ToString($fmt)}}}}
 }
}
$a=Invoke-LabArm GET $acct $ver
if ($a.tags.campaign -cne $campaign -or $a.tags.owner -cne $tags.owner -or $a.tags.qualification -cne 'q1-only' -or $a.location -cne $region -or !$a.identity.principalId -or !$a.properties.disableLocalAuth -or $a.properties.publicNetworkAccess -ne $false){throw 'automation'}
$w=Invoke-LabArm GET $wf 2019-05-01
if ($w.tags.campaign -cne $campaign -or $w.tags.qualification -cne 'h31' -or $w.properties.state -ne 'Enabled' -or $w.properties.parameters.identity.value -ine $guardId -or $w.properties.parameters.target.value -ine $target -or $w.properties.definition.actions.Watch.actions.Wait.inputs.interval.count -ne 60){throw 'guard'}
$run=(Invoke-LabArm GET "$wf/runs" 2019-05-01).value
if($run.Count){throw 'guard already in use'}
$actions=@('Microsoft.ContainerService/managedClusters/read','Microsoft.ContainerService/managedClusters/start/action','Microsoft.ContainerService/managedClusters/stop/action','Microsoft.KubernetesConfiguration/extensions/read','Microsoft.KubernetesConfiguration/fluxConfigurations/read','Microsoft.KubernetesConfiguration/fluxConfigurations/write')
$observe=@('Microsoft.Logic/workflows/read','Microsoft.Logic/workflows/runs/read','Microsoft.Logic/workflows/runs/actions/repetitions/read')
function Confirm-Scope($scope,$role){
 $pidQ=$a.identity.principalId
 $assignment=New-TrgGuid "$scope/$pidQ/$role"
 $path="$scope/providers/Microsoft.Authorization/roleAssignments/$assignment"
 if($Apply -and $scope -ceq $wf){
   $list=Invoke-LabArm GET "$scope/providers/Microsoft.Authorization/roleAssignments" 2022-04-01
   if($list.nextLink){throw 'partial'}
   if($list.value.id -notcontains $path){Grant-TrgRole $scope $pidQ $role ServicePrincipal}
 }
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
foreach($base in $twin){
 $scope="$root/providers/Microsoft.Storage/storageAccounts/$base/blobServices/default/containers/trg-qualification-01"
 $c=Invoke-LabArm GET $scope 2023-05-01
 if($c.properties.metadata.purpose -ne 'trgq1' -or $c.properties.publicAccess -ne 'None'){throw 'scope'}
 Confirm-Scope $scope $read
}
@{at=[datetime]::UtcNow.ToString("o");start=$start.ToString($fmt);limit=$limit.ToString($fmt);target=$lab.properties.powerState.code;guard='not-triggered';workflow_read=$true;aks_scope=$true;storage_read=2;principals='control-only'}|ConvertTo-Json -Compress
