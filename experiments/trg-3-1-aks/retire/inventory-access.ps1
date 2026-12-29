. "$PSScriptRoot/../infra/control.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-archive-19d3b7b"
$ver='2024-10-23'
$a=Invoke-LabArm GET $acct $ver
if ($a.tags.campaign -cne $campaign -or $a.tags.owner -cne $tags.owner -or $a.location -cne $region -or !$a.identity.principalId -or !$a.properties.disableLocalAuth -or $a.properties.publicNetworkAccess -ne $false){throw 'identity or configuration'}
$read=New-TrgRole 'inventory-only' @(
 'Microsoft.Resources/subscriptions/resourceGroups/read',
 'Microsoft.Resources/subscriptions/resourceGroups/resources/read',
 'Microsoft.Storage/storageAccounts/read',
 'Microsoft.Storage/storageAccounts/blobServices/containers/read',
 'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/read',
 'Microsoft.ContainerRegistry/registries/read',
 'Microsoft.ContainerService/managedClusters/read',
 'Microsoft.Logic/workflows/read',
 'Microsoft.Authorization/roleDefinitions/read'
) @()
Grant-TrgRole $root $a.identity.principalId $read ServicePrincipal
'grant read-only inventory RG'
