. "$PSScriptRoot/control.ps1"
Assert-LabGroup
function UtcFrom-TrgValue($value) {
 if ($null -ne $value){ ([datetime]$value).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
}
$inv=Invoke-LabArm GET "$root/resources" 2021-04-01
if ($inv.nextLink){throw 'incomplete inventory'}
$jobs=@()
$logic=@()
$tasks=@()
$power=@()
foreach ($item in $inv.value){
 if($item.type -notin @('Microsoft.ContainerInstance/containerGroups','Microsoft.Logic/workflows','Microsoft.ContainerService/managedClusters','Microsoft.Compute/virtualMachines')){continue}
 if($item.tags.campaign -cne $campaign -or $item.location -cne $region){throw 'mixed scope'}
 switch ($item.type) {
  'Microsoft.Logic/workflows' {
   $w=Invoke-LabArm GET $item.id 2019-05-01
   $logic+=@{name=$w.name;state=$w.properties.state}
  }
  'Microsoft.ContainerInstance/containerGroups' {
   $c=Invoke-LabArm GET $item.id 2023-05-01
   if($c.properties.containers.Count -ne 1 -or $c.properties.ipAddress -or $c.properties.restartPolicy -ne 'Never'){throw 'unexpected job'}
   $v=$c.properties.containers[0].properties
   $t=$v.instanceView.currentState
   $jobs+=@{name=$item.name;state=$c.properties.instanceView.state;process=$t.state;exit=$t.exitCode;start=UtcFrom-TrgValue $t.startTime;end=UtcFrom-TrgValue $t.finishTime;cpu=$v.resources.requests.cpu;gib=$v.resources.requests.memoryInGB;source=$c.tags.source}
  }
  'Microsoft.ContainerService/managedClusters' {
   if($item.name -cne $aks){throw 'unexpected cluster'}
   $cl=Invoke-LabArm GET $item.id 2025-10-01
   $power+=@{kind='AKS';state=$cl.properties.powerState.code}
  }
  'Microsoft.Compute/virtualMachines' {throw 'unexpected compute'}
 }
}
$acrRoot="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$reg=Invoke-LabArm GET $acrRoot 2025-11-01
if ($reg.tags.campaign -cne $campaign -or $reg.properties.loginServer -cne "$acr.azurecr.io"){throw 'registry'}
$series=Invoke-LabArm GET "$acrRoot/runs" 2019-06-01-preview
if ($series.nextLink){throw 'incomplete tasks'}
foreach($run in $series.value){
 $r=$run.properties
 $tasks+=@{id=$r.runId;state=$r.status;start=UtcFrom-TrgValue $r.startTime;end=UtcFrom-TrgValue $r.finishTime;cpu=$r.agentConfiguration.cpu;outputs=@($r.outputImages|ForEach-Object {$_.repository+'@'+$_.digest})}
}
@{scope="dedicated ARM only";survey_utc=UtcFrom-TrgValue ([DateTime]::UtcNow);target=$power;aci=$jobs;workflows=$logic;acr=$tasks;registered=UtcFrom-TrgValue $reg.properties.creationDate;resources=$inv.value.Count}|ConvertTo-Json -Depth 7 -Compress
