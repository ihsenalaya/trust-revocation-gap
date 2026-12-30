param([ValidatePattern('^[0-9a-f]{40}$')] [string]$Revision,
[ValidateSet('bridge','flow','signature','private','disk','recovery','audit')][string]$Profile)
. "$PSScriptRoot/control.ps1"
$df=@{bridge='terraform/powercheck/Dockerfile';flow='bgimage/flowcheck/Dockerfile';signature='kyverno/bench/Dockerfile';private='gitops/private/Dockerfile';disk='qualification/private/Dockerfile';recovery='gitops/extension/Dockerfile';audit='terraform/powercheck/replay.Dockerfile'}[$Profile]
if (!$df -or !$Revision){throw 'explicit public test selection required'}
$timeout=if($Profile -eq 'flow'){900}else{600}
$context=if($Profile -eq "private"){"experiments/trg-3-1-aks/gitops/private"}else{"experiments/trg-3-1-aks"}
if($Profile -eq "private"){$df="Dockerfile"}
Assert-LabGroup
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$r=Invoke-LabArm GET $reg 2023-07-01
if($r.tags.campaign -cne $campaign -or $r.sku.name -ne 'Basic' -or $r.properties.adminUserEnabled -or $r.properties.anonymousPullEnabled){throw 'ACR ownership'}
$build=@{type='DockerBuildRequest';dockerFilePath=$df;isPushEnabled=$false;isNoCache=$true;imageNames=@();timeout=$timeout;platform=@{os='Linux';architecture='amd64'};sourceLocation="https://github.com/ihsenalaya/trust-revocation-gap.git#$($Revision):$context"}
$result=Invoke-LabArm POST "$reg/scheduleRun" 2019-06-01-preview $build
$result.properties|Select-Object runId,status,createTime
