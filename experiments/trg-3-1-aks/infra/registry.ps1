. "$PSScriptRoot/control.ps1"
Assert-LabGroup
$ereg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$initial=(Invoke-LabArm GET "$root/resources" 2021-04-01).value
if($initial.id -notcontains $ereg){
 $r=Invoke-LabArm PUT $ereg 2023-07-01 @{sku=@{name='Basic'};location=$region;tags=$tags;properties=@{adminUserEnabled=$false;anonymousPullEnabled=$false;dataEndpointEnabled=$false;publicNetworkAccess='Enabled';policies=@{exportPolicy=@{status='enabled'}}}}
 'ACR requested'
}
$tfstate="$root/providers/Microsoft.Storage/storageAccounts/$($twin[0])/blobServices/default/containers/tfstate"
$tf=Invoke-LabArm PUT $tfstate 2023-05-01 @{properties=@{publicAccess='None'}}
'TF private '+$tf.properties.publicAccess
$secid="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-tfplan"
$u=Invoke-LabArm PUT $secid 2023-01-31 @{location=$region;tags=$tags}
Grant-TrgRole $tfstate $u.properties.principalId "/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/ba92f5b4-2d11-453d-a403-e96b0029c9fe" ServicePrincipal
Grant-TrgRole "$root/providers/Microsoft.Storage/storageAccounts/$($twin[0])/blobServices/default/containers/source" $u.properties.principalId "/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1" ServicePrincipal
Grant-TrgRole $root $u.properties.principalId "/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7" ServicePrincipal
'TF reader granted'
$r=Invoke-LabArm GET $ereg 2023-07-01
$r.properties.provisioningState
