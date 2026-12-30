. "$PSScriptRoot/../../infra/control.ps1"
Assert-LabGroup
$template=[IO.File]::ReadAllText("$PSScriptRoot/extension.json")|ConvertFrom-Json -AsHashtable
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$cluster=Invoke-LabArm GET $target 2026-03-01
if($cluster.tags.qualification -ne "power-only-v1" -or $cluster.tags.campaign -cne $campaign -or $cluster.id -ine $target){throw 'ownership'}

$ex=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/extensions" 2025-03-01
$fl=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations" 2025-04-01
$base="https://management.azure.com$target/providers/Microsoft.KubernetesConfiguration/extensionTypes/microsoft.flux/versions"

$u="$($base)?api-version=2024-11-01-preview&releaseTrain=Stable"
$all=@()
$seen=[Collections.Generic.HashSet[string]]::new()
while($u){
 if($seen.Count -gt 16 -or !$seen.Add($u) -or ([Uri]$u).GetLeftPart([UriPartial]::Path) -ine $base){throw 'catalogue incoherent'}
 $r=Invoke-WebRequest -Method GET -Uri $u -Headers $hdr -MaximumRedirection 0 -TimeoutSec 60 -SkipHttpErrorCheck
 $x=$r.Content|ConvertFrom-Json
 if($r.statusCode -ne 200){throw "catalogue HTTP $($r.statusCode)"}
 $all+=@($x.value)
 $u=$x.nextLink
}
$unique=@($all.name|Sort-Object -Unique)
$pick=@($all|Where-Object {$_.name -ceq "1.26.7"})
if($all.Count -ne $unique.Count -or $pick.Count -ne 1 -or $pick[0].properties.unsupportedKubernetesVersions.managedCluster.Count -ne 0){throw "unqualified version"}
if($ex.value.count -ne 0 -or $fl.value.count -ne 0 -or $ex.nextLink -or $fl.nextLink){throw "existing or partial"}
$req=@{properties=@{mode='Incremental';template=$template}}
$r=Invoke-LabArm POST "$root/providers/Microsoft.Resources/deployments/trg31-flux-check/validate" 2022-09-01 $req
@{utc=[datetime]::UtcNow.ToString("o");status=$cluster.properties.provisioningState;existing=$ex.value.Count;configs=$fl.value.Count;entries=$all.Count;unique=$unique.Count;pages=$seen.Count;stableCandidate=$pick.Count;name=$pick[0].name;unsupported=$pick[0].properties.unsupportedKubernetesVersions.managedCluster;train="Stable";validation=$r.properties.provisioningState;digest=[string]$r.properties.templateHash;count=$r.properties.validatedResources.Count;installed=$false}|ConvertTo-Json -Compress
