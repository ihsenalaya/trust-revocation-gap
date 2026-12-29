param($Job)
. "$PSScriptRoot/control.ps1"
Assert-LabGroup
$wf="$root/providers/Microsoft.Logic/workflows/stop-$Job"
$cid="$root/providers/Microsoft.ContainerInstance/containerGroups/$Job"
$w=Invoke-LabArm GET $wf 2019-05-01
$r=Invoke-LabArm GET $cid 2023-05-01
if($w.tags.campaign -cne $campaign -or $r.tags.campaign -cne $campaign -or $w.properties.definition.actions.ReadTarget.inputs.uri -cne "https://management.azure.com$($cid)?api-version=2023-05-01"){throw 'guard'}
if($r.properties.instanceView.state -notin @('Failed','Succeeded','Stopped') -or $r.properties.containers[0].properties.instanceView.currentState.state -ne 'Terminated' -or $r.properties.restartPolicy -ne 'Never'){throw 'Not terminal'}
if($w.properties.state -eq 'Enabled'){ $null=Invoke-LabArm POST "$wf/disable" 2019-05-01 }
(Invoke-LabArm GET $wf 2019-05-01).properties.state
