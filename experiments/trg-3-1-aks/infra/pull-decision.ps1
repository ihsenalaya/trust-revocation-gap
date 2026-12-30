param([switch]$Grant)
. "$PSScriptRoot/control.ps1"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$c=Invoke-LabArm GET $target 2026-03-01
$r=Invoke-LabArm GET $reg 2023-07-01
if($c.tags.campaign -cne $campaign -or $c.id -ine $target -or $r.tags.campaign -cne $campaign -or $r.properties.adminUserEnabled -or $r.properties.anonymousPullEnabled){throw 'ownership'}
$principal=$c.properties.identityProfile.kubeletidentity.objectId
$role="/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/7f951dda-4ed3-4680-a7ca-43fe172d538d"
if(!$principal){throw 'principal'}
$roles=Invoke-LabArm GET "$reg/providers/Microsoft.Authorization/roleAssignments" 2022-04-01
if($roles.nextLink){throw 'partial'}
$direct=@($roles.value|Where-Object {$_.properties.principalId -ieq $principal -and $_.properties.scope -ieq $reg})
if($Grant -and !$direct.Count){
 if($c.properties.powerState.code -ne 'Stopped' -or $r.properties.roleAssignmentMode -match 'Abac'){throw 'pull guard'}
 Grant-TrgRole $reg $principal $role ServicePrincipal
}
$a=Invoke-LabArm GET "$reg/providers/Microsoft.Authorization/roleAssignments" 2022-04-01
$ok=@($a.value|Where-Object {$_.properties.principalId -ieq $principal -and $_.properties.scope -ieq $reg -and $_.properties.roleDefinitionId -ieq $role})
if($ok.Count -ne 1 -or $a.nextLink){throw 'pull not confirmed'}
@{at=[datetime]::UtcNow.ToString('o');role='AcrPull';principal='kubelet';scope='lab-registry';verified=$true}|ConvertTo-Json -Compress
