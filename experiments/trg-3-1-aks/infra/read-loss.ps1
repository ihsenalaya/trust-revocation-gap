param([ValidatePattern('^aci-trg31-loss-[0-9]{2}$')][string]$Job)
. "$PSScriptRoot/control.ps1"
Assert-LabGroup
$wf="$root/providers/Microsoft.Logic/workflows/stop-$Job"
$cid="$root/providers/Microsoft.ContainerInstance/containerGroups/$Job"
$w=Invoke-LabArm GET $wf 2019-05-01
$r=Invoke-LabArm GET $cid 2023-05-01
if($w.tags.campaign -cne $campaign -or $r.tags.campaign -cne $campaign -or $w.properties.parameters.aci.value -cne $cid){throw 'ownership'}
'State at '+[DateTime]::UtcNow.ToString('o')+' '+$r.properties.instanceView.state
$c=$r.properties.containers[0].properties.instanceView
$c.currentState |Select-Object state,exitCode,startTime,finishTime
if ($c.currentState.state -in @("Running","Terminated")){
  try { $a=Invoke-LabArm GET "$cid/containers/runner/logs" 2023-05-01; $a.content -split "\n"|Where-Object {$_ -match '^LEASE |^SAMPLE '}|Select-Object -first 2 }catch{ 'logs unavailable' }
}
foreach($entry in (Invoke-LabArm GET "$wf/runs" 2019-05-01).value|Select-Object -first 6){
 $act=(Invoke-LabArm GET "$($entry.id)/actions" 2019-05-01).value
 $entry.properties.startTime.ToUniversalTime().ToString('o')+' '+$entry.properties.status+' '+(($act|ForEach-Object {$_.name+"="+$_.properties.status}) -join ' ')
}
