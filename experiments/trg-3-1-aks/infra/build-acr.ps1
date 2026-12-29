param([ValidatePattern('^[0-9a-f]{40}$')] [string]$Revision)
. "$PSScriptRoot/control.ps1"
Assert-LabGroup
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$r=Invoke-LabArm GET $reg 2023-07-01
if($r.tags.campaign -cne $campaign -or $r.sku.name -ne 'Basic' -or $r.properties.adminUserEnabled -or $r.properties.anonymousPullEnabled){throw 'ACR ownership'}
$build=@{type='DockerBuildRequest';dockerFilePath='Dockerfile';isPushEnabled=$true;isNoCache=$true;imageNames=@('trg/multitrust:{{.Run.ID}}');timeout=600;platform=@{os='Linux';architecture='amd64'};sourceLocation="https://github.com/ihsenalaya/trust-revocation-gap.git#$($Revision):experiments/trg-3-1-aks/multitrust"}
$result=Invoke-LabArm POST "$reg/scheduleRun" 2019-06-01-preview $build
$result.properties|Select-Object runId,status,createTime
