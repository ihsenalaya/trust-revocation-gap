. "$PSScriptRoot/control.ps1"

Assert-LabGroup
$rgitems=(Invoke-LabArm GET "$root/resources" 2021-04-01).value
if($rgitems.type -contains 'Microsoft.ContainerService/managedClusters'){throw "Check existing AKS"}
$stopid="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop"
$stoprole=New-TrgRole 'stop-only' @('Microsoft.ContainerService/managedClusters/read','Microsoft.ContainerService/managedClusters/stop/action') @()
$controller=Invoke-LabArm PUT $stopid 2023-01-31 @{location=$region;tags=$tags}
Grant-TrgRole $root $controller.properties.principalId $stoprole ServicePrincipal
$scope="$root/providers/Microsoft.Storage/storageAccounts/$($twin[0])/blobServices/default/containers/state"
Grant-TrgRole $scope $controller.properties.principalId "/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1" ServicePrincipal
'stop controller authorized'
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$u=Invoke-LabArm GET "$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-test" 2023-01-31
Grant-TrgRole $reg $u.properties.principalId "/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/7f951dda-4ed3-4680-a7ca-43fe172d538d" ServicePrincipal
'ACR pull scope'
