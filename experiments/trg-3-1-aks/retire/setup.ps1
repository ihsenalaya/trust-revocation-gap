. "$PSScriptRoot/../infra/control.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-archive-19d3b7b"
$ver='2024-10-23'
$list=Invoke-LabArm GET "$root/resources" 2021-04-01
if ($list.nextLink -or $list.value.type -contains 'Microsoft.ContainerService/managedClusters'){throw "scope"}
if($list.value.id -notcontains $acct){
 $x=Invoke-LabArm PUT $acct $ver @{location=$region;tags=$tags;identity=@{type='SystemAssigned'};properties=@{sku=@{name='Basic'};disableLocalAuth=$true;publicNetworkAccess=$false}}
}
$a=Invoke-LabArm GET $acct $ver
if ($a.tags.campaign -cne $campaign -or $a.tags.owner -cne $tags.owner -or $a.location -cne $region -or !$a.identity.principalId -or !$a.properties.disableLocalAuth -or $a.properties.publicNetworkAccess -ne $false){throw 'identity or configuration'}
$read=New-TrgRole 'aci-copy-only' @('Microsoft.ContainerInstance/containerGroups/read','Microsoft.ContainerInstance/containerGroups/containers/logs/read') @()
Grant-TrgRole $root $a.identity.principalId $read ServicePrincipal
$rid=New-TrgGuid "$root/append-verify"
$role=Invoke-LabArm GET "$root/providers/Microsoft.Authorization/roleDefinitions/$rid" 2022-04-01
if($role.properties.roleName -ne "$campaign-append-verify" -or $role.properties.permissions[0].actions.Count -gt 0 -or $role.properties.permissions[0].dataActions.Count -ne 2){throw 'grant scope'}
foreach($account in $twin){
 $scope="$root/providers/Microsoft.Storage/storageAccounts/$account/blobServices/default/containers/evidence"
 Grant-TrgRole $scope $a.identity.principalId $role.id ServicePrincipal
}
$a.properties.state
(Invoke-LabArm GET "$acct/runtimeEnvironments" $ver).value | ForEach-Object {$_.name+" "+$_.properties.runtime.version}
