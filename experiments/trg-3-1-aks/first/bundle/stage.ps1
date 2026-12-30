param([switch]$Stage)
. "$PSScriptRoot/../../infra/control.ps1"
. "$PSScriptRoot/../../control/review/region.ps1"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$cl=Invoke-LabArm GET $target 2026-03-01
if($cl.id -ine $target -or $cl.tags.campaign -cne $campaign -or $cl.tags.qualification -cne 'power-only-v1' -or
   (Get-TrgHash $cl.properties.resourceUID) -cne '91326d32e194cefeb1b8729295da2d84ebe3f88e5634ca247a77fa6c6c4ce1a5' -or
   !$cl.properties.apiServerAccessProfile.enablePrivateCluster -or !$cl.properties.apiServerAccessProfile.disableRunCommand -or
   $cl.properties.powerState.code -ne 'Stopped' -or $cl.properties.provisioningState -ne 'Succeeded'){throw 'target'}

$here=(Resolve-Path "$PSScriptRoot/../../gitops/extension").Path
. "$here/runq.ps1"
$fl=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations" 2025-04-01
if($fl.value.Count -ne 1 -or $fl.nextLink -or $fl.value[0].name -ne "trg31-qualification"){throw 'prior state'}
$old=$fl.value[0].properties
if($old.namespace -ne 'trg-aks-system' -or $old.scope -ne 'namespace' -or $old.sourceKind -ne 'GitRepository' -or $old.gitRepository.repositoryRef.commit -cne '5ff2ccaba543f5bccb449c998c53150da004fab8' -or
   $old.provisioningState -ne 'Succeeded' -or $old.kustomizations.controller.prune -or $old.kustomizations.green.prune){throw 'source ownership'}
if((Get-Q1Receipt opening).n -or (Get-Q1Receipt result).n){throw 'existing attempt'}
$template=[IO.File]::ReadAllText("$PSScriptRoot/pins.json")|ConvertFrom-Json -AsHashtable
$props=$template.resources[0].properties
if ($template.resources.Count -ne 1 -or $template.resources[0].name -ne $fl.value[0].name -or $props.scope -ne 'namespace' -or $props.namespace -ne $old.namespace -or $props.kustomizations.Count -ne 2){throw 'scope'}
foreach($n in 'controller','green'){
 $before=$old.kustomizations.$n
 $after=$props.kustomizations.$n
 if($before.path -cne $after.path -or $after.force -or $after.prune -or $after.postBuild.substitute.TRG_REVISION -cne $old.gitRepository.repositoryRef.commit){throw 'content'}
}
$body=@{properties=@{mode='Incremental';template=$template;parameters=@{registry=@{value="$acr.azurecr.io"}}}}
$dep="$root/providers/Microsoft.Resources/deployments/trg31-q-source-oci"
$all=Invoke-LabArm GET "$root/providers/Microsoft.Resources/deployments" 2022-09-01
if ($all.nextLink -or $all.value.id -contains $dep){throw 'occupied'}
$val=Invoke-LabArm POST "$dep/validate" 2022-09-01 $body
if($val.properties.provisioningState -ne "Succeeded" -or [string]$val.properties.templateHash -cne '7809249890379294668' -or $val.properties.validatedResources.Count -ne 1){throw "deployment validation"}
$r=Invoke-WebRequest -Method POST -Uri "https://management.azure.com$dep/whatIf?api-version=2022-09-01" -Headers $hdr -ContentType 'application/json' -Body ($body|ConvertTo-Json -Depth 85 -Compress) -SkipHttpErrorCheck -TimeoutSec 90 -MaximumRedirection 0
$loc=$r.Headers.Location|Select-Object -First 1
for($i=0;$r.StatusCode -eq 202 -and $i -lt 12;$i++){
 if(!$loc -or !([string]$loc).StartsWith("https://management.azure.com/subscriptions/$subid/",[StringComparison]::OrdinalIgnoreCase)){throw 'location'}
 Start-Sleep -Seconds 3
 $r=Invoke-WebRequest -Method GET -Uri $loc -Headers $hdr -SkipHttpErrorCheck -TimeoutSec 30 -MaximumRedirection 0
}
if($r.StatusCode -ne 200){throw "preview $($r.StatusCode)"}
$pv=$r.Content|ConvertFrom-Json
$v=@($pv.properties.changes|Where-Object {$_.changeType -notin 'NoChange','Ignore'})
if($pv.status -ne 'Succeeded' -or $v.Count -ne 1 -or $v[0].resourceId -ine $fl.value[0].id -or $v[0].changeType -ne 'Modify'){throw ('preview rejected '+$pv.status+' '+($v.changeType -join ','))}
$paths=@($v[0].delta.path)
if($Stage){
 if(!$paths.Count -or @($paths|Where-Object {$_ -notmatch '^properties\.(sourceKind|gitRepository|ociRepository|kustomizations\.(controller|green)\.syncIntervalInSeconds)(\.|$)'}).Count){throw "unexpected diff"}
 $write=Invoke-WebRequest -Method PUT -Uri "https://management.azure.com$($dep)?api-version=2022-09-01" -Headers ($hdr+@{'If-None-Match'='*'}) -ContentType 'application/json' -Body ($body|ConvertTo-Json -Compress -Depth 80) -SkipHttpErrorCheck -TimeoutSec 95 -MaximumRedirection 0
}
@{utc=[datetime]::UtcNow.ToString('o');type=$v[0].changeType;paths=$paths;status=$write.StatusCode;workload=0}|ConvertTo-Json -Compress
