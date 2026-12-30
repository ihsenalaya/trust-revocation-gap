param([switch]$Apply)
. "$PSScriptRoot/../../infra/control.ps1"
. "$PSScriptRoot/../../control/review/region.ps1"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$cl=Invoke-LabArm GET $target 2026-03-01
if($cl.id -ine $target -or $cl.tags.campaign -cne $campaign -or $cl.tags.qualification -cne 'power-only-v1' -or
   (Get-TrgHash $cl.properties.resourceUID) -cne '91326d32e194cefeb1b8729295da2d84ebe3f88e5634ca247a77fa6c6c4ce1a5' -or
   !$cl.properties.apiServerAccessProfile.enablePrivateCluster -or !$cl.properties.apiServerAccessProfile.disableRunCommand -or
   $cl.properties.powerState.code -ne 'Running' -or $cl.properties.provisioningState -ne 'Succeeded'){throw 'target'}
$ext=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/extensions" 2025-03-01
$fl=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations" 2025-04-01
if($ext.value.Count -ne 1 -or $ext.nextLink -or $fl.nextLink -or $fl.value.Count -ne 1 -or $fl.value[0].name -ne 'trg31-qualification' -or $ext.value[0].name -ne 'trg31-flux' -or $ext.value[0].properties.version -ne '1.26.7'){throw 'prior state'}
if($ext.value[0].properties.provisioningState -ne 'Creating' -or $ext.value[0].properties.autoUpgradeMinorVersion -ne $false -or
   $ext.value[0].properties.extensionType -ine 'microsoft.flux' -or $ext.value[0].properties.configurationSettings.'multiTenancy.enforce' -ne 'true' -or
   $ext.value[0].properties.releaseTrain -ne "Stable" -or $ext.value[0].properties.scope.cluster.releaseNamespace -cne "flux-system"){throw 'prior release mismatch'}
$here=(Resolve-Path "$PSScriptRoot/../../gitops/extension").Path
. "$here/runq.ps1"
$state=& "$PSScriptRoot/status.ps1" |ConvertFrom-Json
if ($state.guard -ne 'Running' -or $state.jobs.Count -ne 1 -or $state.jobs[0].status -ne 'Running' -or $state.config -or
    $state.power -ne 'Running' -or $state.operation -ne 'Succeeded' -or $state.flux -ne 'Creating' -or
    @($state.jobs[0].lines|Where-Object {$_.step -in 'stop','reconcile','flux','halt'}).Count){throw 'session'}
if((Get-Q1Receipt opening).n -or (Get-Q1Receipt result).n){throw 'previous'}
$path="$target/providers/Microsoft.KubernetesConfiguration/extensions/trg31-flux"
$x=Invoke-LabArm GET $path 2025-03-01
$when=([datetime]$x.systemData.lastModifiedAt).ToUniversalTime()
if ($when.ToString('yyyyMMddTHHmmss') -cne '20261230T031859' -or $x.properties.provisioningState -ne 'Creating' -or
    $x.properties.statuses[0].code -ne 'InstallationFailed' -or @($x.properties.configurationSettings.psobject.properties).Count -ne 1 -or
    $x.properties.configurationSettings.'multiTenancy.enforce' -ne 'true'){throw 'prior operation changed'}
$limit=($state.jobs[0].lines|Where-Object step -eq watch|Select-Object -Last 1).limit
if([datetime]::UtcNow -lt $when.AddMinutes(45) -or [datetime]::UtcNow -gt ([datetime]'2026-12-30T05:05:00Z').ToUniversalTime() -or
    [datetimeoffset]::UtcNow.ToUnixTimeSeconds()+420 -ge $limit){throw 'time'}
$payload=@{properties=@{extensionType='microsoft.flux';autoUpgradeMinorVersion=$false;releaseTrain='Stable';version='1.26.7';scope=@{cluster=@{releaseNamespace='flux-system'}}
 configurationSettings=@{'multiTenancy.enforce'='true';'source-controller.resources.limits.memory'='4Gi';'source-controller.resources.requests.memory'='300Mi'}}}
if($Apply){
 if ($state.jobs[0].lines[0].extension -ne 'Failed' -or
    @($state.jobs[0].lines|Where-Object {$_.step -eq 'start' -and $_.http -eq 202 -and $_.at -ge 1798606380}).Count -ne 1){throw 'session changed'}
 $r=Invoke-WebRequest -Method PUT -Headers $hdr -Uri "https://management.azure.com$($path)?api-version=2025-03-01" -MaximumRedirection 0 -SkipHttpErrorCheck -TimeoutSec 60 -ContentType 'application/json' -Body ($payload|ConvertTo-Json -Compress -Depth 10)
 if($r.StatusCode -notin 200,201,202){$errorCode=($r.Content|ConvertFrom-Json).error.code}
}
@{utc=[datetime]::UtcNow.ToString('o');previous=$when;status=$r.StatusCode;code=$errorCode;scope='source-controller';launch=$false}|ConvertTo-Json -Compress
