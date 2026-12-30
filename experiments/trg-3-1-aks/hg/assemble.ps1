param([ValidatePattern('^[0-9a-f]{40}$')] [string]$Revision,[ValidateSet('pilot')] [string]$Stage)
. "$PSScriptRoot/../infra/control.ps1"
if(!$Revision -or !$Stage){throw 'explicit pin'}
$df="hg/$Stage.Dockerfile"
$context='experiments/trg-3-1-aks'
$timeout=720
Assert-LabGroup
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$r=Invoke-LabArm GET $reg 2023-07-01
if($r.tags.campaign -cne $campaign -or $r.sku.name -ne 'Basic' -or $r.properties.adminUserEnabled -or $r.properties.anonymousPullEnabled){throw 'ACR ownership'}
$build=@{type='DockerBuildRequest';dockerFilePath=$df;isPushEnabled=$true;isNoCache=$false;imageNames=@("trg/hc-$($Stage):{{.Run.ID}}");timeout=$timeout;platform=@{os='Linux';architecture='amd64'};sourceLocation="https://github.com/ihsenalaya/trust-revocation-gap.git#$($Revision):$context"}
foreach($pin in @(@{id='dd26';digest='sha256:8509fa7e16acd39e62412a7f5372b3e50e258237bea91ec79bb61afd741fb65e'},@{id='dd21';digest='sha256:7d4183221df485ab665db7c2639910dd1e90fc9c66e7a442d327c0bc86fe5b3d'},@{id='dd1m';digest='sha256:969fc51cc45d551b306b746c9467f7fc233a360441f9535c0389b81a36e5646c'},@{id='dd1j';digest='sha256:18c7737aa3ddbb43ef2f1410f984469d2a0765991ba48ae702f205b9013eb910'},@{id='dd1k';digest='sha256:ac0c7f3c9f7943650670a81ac0a8b5a3d87c3d8c7a5e71c58a3a5e08d59afbab'})){
 $p=(Invoke-LabArm GET "$reg/runs/$($pin.id)" 2019-06-01-preview).properties
 if($p.status -ne 'Succeeded' -or $p.outputImages.Count -ne 1 -or $p.outputImages[0].digest -cne $pin.digest){throw 'ACR inputs'}
}
$build.arguments=@(@{name='REGISTRY';value="$acr.azurecr.io";isSecret=$false})
$result=Invoke-LabArm POST "$reg/scheduleRun" 2019-06-01-preview $build
$result.properties|Select-Object runId,status,createTime|ConvertTo-Json -Compress
