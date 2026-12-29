param($Job)
. "$PSScriptRoot/control.ps1"
Assert-LabGroup
$cid="$root/providers/Microsoft.ContainerInstance/containerGroups/$Job"
if ((Invoke-LabArm GET "$root/resources" 2021-04-01).value.id -notcontains $cid){'no ACI';return}
$r=Invoke-LabArm GET $cid 2023-05-01
if($r.tags.campaign -cne $campaign -or $r.properties.ipAddress){throw 'ownership / IP'}
$c=$r.properties.containers[0].properties.instanceView
$r.properties.provisioningState;$r.properties.instanceView.state
$c.currentState |Select-Object state,exitCode,startTime,finishTime
$c.events |Select-Object -Last 4 -Property name,count
if($c.currentState.state -eq 'Terminated'){
 $z=Invoke-LabArm GET "$cid/containers/runner/logs" 2023-05-01
 $z.content -split "`n"|Where-Object {$_ -match '^(OCI_|TF_|KY_|abort |receipt_error|sealed |PLAN_|\{"(stage|checks|attempt))' }|ForEach-Object {$_.Substring(0,[Math]::Min($_.Length,1300))}
}
