. "$PSScriptRoot/../../infra/control.ps1"
Assert-LabGroup
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$wf="$root/providers/Microsoft.Logic/workflows/trg31-q-empty-stop"
$w=Invoke-LabArm GET $wf 2019-05-01
$rr=(Invoke-LabArm GET "$wf/runs" 2019-05-01).value
if($rr.Count -ne 1 -or $rr[0].properties.workflow.id -ine "$wf/versions/$($w.properties.version)" -or $w.properties.parameters.target.value -ine $target -or $w.tags.campaign -cne $campaign){throw 'workflow identity'}
$r=$rr[0]
$ev=[ordered]@{at=[datetime]::UtcNow.ToString("o");status=$r.properties.status;start=$r.properties.startTime;end=$r.properties.endTime;deadline=$w.properties.parameters.limit.value}
foreach($a in 'Check','Stop','Wait'){
 $items=Invoke-LabArm GET "$($r.id)/actions/$a/repetitions" 2019-05-01
 if($items.nextLink){throw "incomplete repetitions"}
 $ev[$a]=@($items.value|ForEach-Object {[ordered]@{time=$_.properties.startTime;state=$_.properties.status;code=$_.properties.code}})
}
$ev|ConvertTo-Json -Compress -Depth 6
