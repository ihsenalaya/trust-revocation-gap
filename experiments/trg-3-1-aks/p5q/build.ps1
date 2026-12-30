param([ValidatePattern('^[0-9a-f]{40}$')] [string]$Revision, [ValidateSet('operator','images')][string]$Stage)
. "$PSScriptRoot/../infra/control.ps1"
if(!$Revision -or !$Stage){throw 'explicit pin'}
$df="p5q/$Stage.Dockerfile"
$context='experiments/trg-3-1-aks'
$timeout=720
Assert-LabGroup
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$r=Invoke-LabArm GET $reg 2023-07-01
if($r.tags.campaign -cne $campaign -or $r.sku.name -ne 'Basic' -or $r.properties.adminUserEnabled -or $r.properties.anonymousPullEnabled){throw 'ACR ownership'}
$build=@{type='DockerBuildRequest';dockerFilePath=$df;isPushEnabled=$true;isNoCache=$false;imageNames=@("trg/p5-$($Stage):{{.Run.ID}}");timeout=$timeout;platform=@{os='Linux';architecture='amd64'};sourceLocation="https://github.com/ihsenalaya/trust-revocation-gap.git#$($Revision):$context"}
$result=Invoke-LabArm POST "$reg/scheduleRun" 2019-06-01-preview $build
$result.properties|Select-Object runId,status,createTime|ConvertTo-Json -Compress
