param([switch]$Stage)
. "$PSScriptRoot/../../infra/control.ps1"
. "$PSScriptRoot/../../control/review/region.ps1"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$cl=Invoke-LabArm GET $target 2026-03-01
if($cl.id -ine $target -or $cl.tags.campaign -cne $campaign -or $cl.tags.qualification -cne 'power-only-v1' -or
   (Get-TrgHash $cl.properties.resourceUID) -cne '91326d32e194cefeb1b8729295da2d84ebe3f88e5634ca247a77fa6c6c4ce1a5' -or
   !$cl.properties.apiServerAccessProfile.enablePrivateCluster -or !$cl.properties.apiServerAccessProfile.disableRunCommand -or
   $cl.properties.powerState.code -ne 'Stopped' -or $cl.properties.provisioningState -ne 'Succeeded'){throw 'target'}
$ext=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/extensions" 2025-03-01
$fl=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations" 2025-04-01
if($ext.value.Count -ne 1 -or $ext.nextLink -or $fl.nextLink -or $fl.value.Count -or $ext.value[0].name -ne 'trg31-flux' -or $ext.value[0].properties.version -ne '1.26.7'){throw 'prior state'}
$t=[IO.File]::ReadAllText("$PSScriptRoot/../../gitops/extension/pins.json")|ConvertFrom-Json -AsHashtable
$req=@{properties=@{mode='Incremental';template=$t;parameters=@{registry=@{value="$acr.azurecr.io"}}}}
$dep="$root/providers/Microsoft.Resources/deployments/trg31-q-pins"
$all=Invoke-LabArm GET "$root/providers/Microsoft.Resources/deployments" 2022-09-01
if($all.nextLink -or $all.value.id -contains $dep){throw 'occupied'}
$val=Invoke-LabArm POST "$dep/validate" 2022-09-01 $req
if($val.properties.provisioningState -ne "Succeeded" -or [string]$val.properties.templateHash -cne "10122898247803546096" -or $val.properties.validatedResources.Count -ne 1){throw "deployment validation"}
if($Stage){
 $res=Invoke-WebRequest -Method PUT -Uri "https://management.azure.com$($dep)?api-version=2022-09-01" -Headers ($hdr+@{'If-None-Match'='*'}) -ContentType 'application/json' -Body ($req|ConvertTo-Json -Compress -Depth 80) -SkipHttpErrorCheck -TimeoutSec 95 -MaximumRedirection 0
 if($res.StatusCode -notin 200,201,202){throw "HTTP $($res.StatusCode)"}
}
@{utc=[datetime]::UtcNow.ToString('o');state=$cl.properties.powerState.code;http=$res.StatusCode;template=$val.properties.templateHash;workloads=0}|ConvertTo-Json -Compress
