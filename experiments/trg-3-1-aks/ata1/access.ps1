param([ValidateSet("Prepare","Issue","Close","Check")][string]$Action="Check")
. "$PSScriptRoot/../infra/control.ps1"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-q1-19d3b7b"
$ua="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/trg31-ata1-bootstrap"
$fc="$ua/federatedIdentityCredentials/ata1"
$cs="Microsoft.ContainerService/managedClusters/apiextensions.k8s.io/customresourcedefinitions"
$fp="Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials"
$subject='system:serviceaccount:trg-q1:ata1-installer'
$cl=Invoke-LabArm GET $target 2026-03-01
$issuer=$cl.properties.oidcIssuerProfile.issuerURL
$agent=Invoke-LabArm GET $acct 2024-10-23
$hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes([string]$cl.properties.resourceUID))).ToLowerInvariant()
if($cl.id -ine $target -or $hash -cne "91326d32e194cefeb1b8729295da2d84ebe3f88e5634ca247a77fa6c6c4ce1a5" -or $cl.tags.campaign -cne $campaign -or
   $cl.tags.owner -cne $tags.owner -or !$cl.properties.apiServerAccessProfile.enablePrivateCluster -or !$cl.properties.apiServerAccessProfile.disableRunCommand -or
   !$cl.properties.disableLocalAccounts -or !$cl.properties.securityProfile.workloadIdentity.enabled -or !$cl.properties.aadProfile.enableAzureRBAC -or
   !$cl.properties.oidcIssuerProfile.enabled -or ([uri]$issuer).Scheme -ne 'https' -or !([uri]$issuer).Host.EndsWith('.oic.prod-aks.azure.com') -or
   $agent.tags.campaign -cne $campaign -or $agent.tags.qualification -cne 'q1-only' -or !$agent.identity.principalId){throw 'ownership'}
if($Action -in "Prepare","Issue"){
 if($cl.properties.powerState.code -ne 'Stopped' -or $cl.properties.provisioningState -ne 'Succeeded'){throw 'must be stopped'}
 if([datetime]::UtcNow -gt ([datetime]'2026-12-30T09:44:00Z').ToUniversalTime()){throw 'window closed'}
}
function Get-AtaAssignments($scope){
 $v=Invoke-LabArm GET "$scope/providers/Microsoft.Authorization/roleAssignments" 2022-04-01
 if($v.nextLink){throw 'more assignments'}
 return @($v.value)
}
function Confirm-Temporary($scope,$principal,$name,$permissions,$isData){
 $role="$root/providers/Microsoft.Authorization/roleDefinitions/$(New-TrgGuid "$root/$name")"
 $path="$scope/providers/Microsoft.Authorization/roleAssignments/$(New-TrgGuid "$scope/$principal/$role")"
 if($Action -eq 'Prepare'){
   $roles=Invoke-LabArm GET "$root/providers/Microsoft.Authorization/roleDefinitions" 2022-04-01
   if($roles.value.id -notcontains $role -and !($roles.value|Where-Object {$_.properties.roleName -ceq "$campaign-$name"})){
     if($isData){$null=New-TrgRole $name @() $permissions}else{$null=New-TrgRole $name $permissions @()}
   }
 }
 $def=Invoke-LabArm GET $role 2022-04-01
 $per=$def.properties.permissions
 if($def.properties.roleName -cne "$campaign-$name" -or $per.Count -ne 1 -or $def.properties.assignableScopes.Count -ne 1 -or
    $def.properties.assignableScopes[0] -ine $root -or $per[0].notActions.Count -or $per[0].notDataActions.Count){throw 'unsafe scope'}
 if($isData){
   if($per[0].actions.Count -or (Compare-Object @($per[0].dataActions) $permissions)){throw 'data drift'}
 }elseif($per[0].dataActions.Count -or (Compare-Object @($per[0].actions) $permissions)){throw 'permission drift'}
 $current=@(Get-AtaAssignments $scope|Where-Object id -eq $path)
 if($Action -eq 'Prepare' -and !$current.Count){
   Grant-TrgRole $scope $principal $role ServicePrincipal
   $current=@(Invoke-LabArm GET $path 2022-04-01)
 }
 if(!$current.Count){
   if($Action -eq 'Issue'){throw 'assignment missing'}
   return $false
 }
 $e=$current[0].properties
 if($current.Count -ne 1 -or $e.principalId -ine $principal -or $e.scope -ine $scope -or $e.roleDefinitionId.Split('/')[-1] -ine $role.Split('/')[-1]){throw 'assignment mismatch'}
 if($Action -eq 'Close'){
   $null=Invoke-LabArm DELETE $path 2022-04-01
   if(@(Get-AtaAssignments $scope|Where-Object id -eq $path).Count){throw "revocation not verified"}
   return $false
 }
 return $true
}
$inv=Invoke-LabArm GET "$root/resources" 2021-04-01
if($inv.nextLink){throw 'partial'}
if($Action -eq 'Prepare' -and $inv.value.id -notcontains $ua){
 $null=Invoke-LabArm PUT $ua 2023-01-31 @{location=$region;tags=@{owner=$tags.owner;campaign=$campaign;qualification='ata1-exact';expiry=$tags.expiry}}
}
$m=Invoke-LabArm GET $ua 2023-01-31
if(!$m.properties.principalId -or $m.id -ine $ua -or $m.tags.owner -cne $tags.owner -or $m.tags.campaign -cne $campaign -or $m.tags.qualification -cne 'ata1-exact'){throw 'identity mismatch'}
function Test-AtaFederation {
 $v=Invoke-LabArm GET "$ua/federatedIdentityCredentials" 2023-01-31
 if($v.nextLink -or $v.value.Count -gt 1){throw 'other credential'}
 if(!$v.value.Count){return $false}
 $x=$v.value[0]
 if($x.id -ine $fc -or $x.properties.issuer -cne $issuer -or $x.properties.subject -cne $subject -or $x.properties.audiences.Count -ne 1 -or $x.properties.audiences[0] -cne 'api://AzureADTokenExchange'){throw 'mismatched credential'}
 return $true
}
$active=Test-AtaFederation
if($Action -in 'Prepare','Issue' -and $active){throw 'credential already issued'}
if($Action -eq 'Close' -and $active){
 $null=Invoke-LabArm DELETE $fc 2023-01-31
 if(Test-AtaFederation){throw 'federation remains'}
}
$cleanup=Confirm-Temporary $ua $agent.identity.principalId 'ata1-expire-fic' @("$fp/read","$fp/delete") $false
$grant=Confirm-Temporary $target $m.properties.principalId 'ata1-definition' @("$cs/read","$cs/write") $true
if($Action -eq 'Issue'){
 $wf=Invoke-LabArm GET "$root/providers/Microsoft.Logic/workflows/trg31-p2c01-guard/runs" 2019-05-01
 if($wf.value.Count -ne 1 -or $wf.value[0].properties.status -ne 'Running'){throw 'no guard'}
 $null=Invoke-LabArm PUT $fc 2023-01-31 @{properties=@{issuer=$issuer;subject=$subject;audiences=@('api://AzureADTokenExchange')}}
 if(!(Test-AtaFederation)){throw 'not issued'}
}
@{scope='lab-aks-only';subject=$subject;role_definition_read_write=$grant;can_remove_one_federation=$cleanup;federated=(Test-AtaFederation);step=$Action;utc=[datetime]::UtcNow.ToString('o')}|ConvertTo-Json -Compress
