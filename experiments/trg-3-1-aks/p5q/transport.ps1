param([ValidatePattern('^[0-9a-f]{40}$')][string]$Revision,[ValidateSet('check','verify','publish')][string]$Mode,[ValidatePattern('^[a-z0-9]{2,12}$')][string]$Prior)
. "$PSScriptRoot/../infra/control.ps1"
if(!$Revision -or !$Mode){throw 'pin and mode required'}
Assert-LabGroup
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$r=Invoke-LabArm GET $reg 2025-11-01
if($r.tags.campaign -cne $campaign -or $r.sku.name -ne 'Basic' -or $r.location -ne 'francecentral' -or $r.properties.adminUserEnabled -or $r.properties.anonymousPullEnabled -or $r.properties.roleAssignmentMode -ne 'LegacyRegistryPermissions'){throw 'registry'}
$api='2019-06-01-preview'
$p=(Invoke-LabArm GET "$reg/runs/dd1k" $api).properties
if($p.status -ne 'Succeeded' -or $p.outputImages.Count -ne 1 -or $p.outputImages[0].digest -cne 'sha256:ac0c7f3c9f7943650670a81ac0a8b5a3d87c3d8c7a5e71c58a3a5e08d59afbab' -or $p.outputImages[0].repository -cne 'trg/p5-images'){throw 'source'}
if($Mode -eq 'publish'){
 if(!$Prior){throw 'read check required'}
 $c=(Invoke-LabArm GET "$reg/runs/$Prior" $api).properties
 if($c.status -ne 'Succeeded' -or $c.outputImages.Count -ne 1 -or $c.outputImages[0].repository -cne "trg/p5-ephemeral" -or $c.outputImages[0].digest){throw 'unsuccessful check'}
 $uri=(Invoke-LabArm POST "$reg/runs/$Prior/listLogSasUrl" $api @{}).logLink
 if(([uri]$uri).Scheme -cne "https" -or ([uri]$uri).Host -notlike '*.blob.core.windows.net'){throw 'log source'}
 $resp=Invoke-WebRequest -Method GET -Uri $uri -MaximumRedirection 0 -SkipHttpErrorCheck -TimeoutSec 14
 if($resp.StatusCode -ne 200){throw 'bad receipt'}
 $b=if($resp.Content -is [string]){$resp.Content}else{[Text.Encoding]::UTF8.GetString($resp.Content)}
 if (!$b.Contains('P5_TRANSPORT_OK {"destination_verified":false,"mode":"check","verified_private_source":true,"writes":0}') -or !$b.Contains($Revision)){throw 'prior check mismatch'}
}
$body=[IO.File]::ReadAllBytes("$PSScriptRoot/transport.yaml")
$task=@{type='EncodedTaskRunRequest';encodedTaskContent=[Convert]::ToBase64String($body)
 platform=@{os='Linux';architecture='amd64'};timeout=1200
 values=@(@{name='mode';value=$Mode;isSecret=$false})
 sourceLocation="https://github.com/ihsenalaya/trust-revocation-gap.git#$($Revision):experiments/trg-3-1-aks"}
$result=Invoke-LabArm POST "$reg/scheduleRun" $api $task
$result.properties|Select-Object runId,status,createTime|ConvertTo-Json -Compress
