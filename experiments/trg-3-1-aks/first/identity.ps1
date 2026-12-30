param([switch]$Provision)
. "$PSScriptRoot/../infra/control.ps1"
Assert-LabGroup
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$cl=Invoke-LabArm GET $target 2026-03-01
if($cl.id -ine $target -or $cl.tags.campaign -cne $campaign -or $cl.tags.qualification -cne 'power-only-v1' -or
   !$cl.properties.apiServerAccessProfile.enablePrivateCluster -or !$cl.properties.apiServerAccessProfile.disableRunCommand -or
   !$cl.properties.securityProfile.workloadIdentity.enabled -or !$cl.properties.oidcIssuerProfile.enabled){throw 'cluster'}
$iss=$cl.properties.oidcIssuerProfile.issuerURL
if(!$iss -or ([uri]$iss).Scheme -cne 'https' -or !([uri]$iss).Host.EndsWith('.oic.prod-aks.azure.com')){throw 'AKS issuer'}
$subject='system:serviceaccount:trg-q1:q1-collector'
$action='Microsoft.Storage/storageAccounts/blobServices/containers/blobs'
$rw="$root/providers/Microsoft.Authorization/roleDefinitions/$(New-TrgGuid "$root/create-and-verify")"
$read="/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
$managed="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities"
$me=az ad signed-in-user show --only-show-errors --query id -o tsv
if($LASTEXITCODE -ne 0 -or ![guid]::TryParse($me,[ref]([guid]::Empty))){throw 'reviewer'}
$accounts=@()
foreach($a in $twin){
 $base="$root/providers/Microsoft.Storage/storageAccounts/$a"
 $ac=Invoke-LabArm GET $base 2023-05-01
 if($ac.id -ine $base -or $ac.location -ne 'francecentral' -or $ac.tags.campaign -cne $campaign -or $ac.properties.allowSharedKeyAccess -ne $false -or
    $ac.properties.allowBlobPublicAccess -ne $false -or !$ac.properties.supportsHttpsTrafficOnly){throw 'storage isolation'}
 $accounts+=$base
}
$ct='trg-qualification-01'
$labels=@{owner="trg31-research";campaign=$campaign;qualification="q1";expiry=$tags.expiry}
if($Provision){
 if($cl.properties.powerState.code -ne "Stopped" -or $cl.properties.provisioningState -ne "Succeeded"){throw 'only between sessions'}
 $inv=Invoke-LabArm GET "$root/resources" 2021-04-01
 if($inv.nextLink -or @($inv.value|Where-Object {$_.name -in "trg-q1-copy-a","trg-q1-copy-b"}).Count){throw "occupied"}
 foreach($base in $accounts){
   $lst=Invoke-LabArm GET "$base/blobServices/default/containers" 2023-05-01
   if($lst.nextLink -or $lst.value.name -contains $ct){throw "occupied container"}
 }
 $null=New-TrgRole 'create-and-verify' @() @("$action/add/action","$action/read")
}
$definition=Invoke-LabArm GET $rw 2022-04-01
$per=$definition.properties.permissions
if($definition.properties.roleName -cne "$campaign-create-and-verify" -or $per.Count -ne 1 -or $per[0].actions.Count -or
   $per[0].dataActions.Count -ne 2 -or $per[0].dataActions -notcontains "$action/add/action" -or
   $per[0].dataActions -notcontains "$action/read" -or $per[0].notDataActions.Count){throw 'unexpected access'}
$receipts=@()
for($i=0;$i -lt 2;$i++){
 $letter=@('a','b')[$i]
 $ua="$managed/trg-q1-copy-$letter"
 $scope="$($accounts[$i])/blobServices/default/containers/$ct"
 $cred="$ua/federatedIdentityCredentials/trg-q1"
 if($Provision){
    $null=Invoke-LabArm PUT $scope 2023-05-01 @{properties=@{publicAccess='None';metadata=@{purpose='trgq1'}}}
    $m=Invoke-LabArm PUT $ua 2023-01-31 @{location=$region;tags=$labels}
    if(!$m.properties.principalId){throw 'no identity'}
    Grant-TrgRole $scope $m.properties.principalId $rw ServicePrincipal
    Grant-TrgRole $scope $me $read User
    $null=Invoke-LabArm PUT $cred 2023-01-31 @{properties=@{issuer=$iss;subject=$subject;audiences=@('api://AzureADTokenExchange')}}
 }
 $m=Invoke-LabArm GET $ua 2023-01-31
 $f=Invoke-LabArm GET $cred 2023-01-31
 $c=Invoke-LabArm GET $scope 2023-05-01
 $principal=$m.properties.principalId
 if($m.tags.campaign -cne $campaign -or $m.tags.qualification -cne 'q1' -or !$principal -or $c.properties.publicAccess -ne 'None' -or
   $c.properties.metadata.purpose -ne 'trgq1' -or $f.properties.issuer -cne $iss -or $f.properties.subject -cne $subject -or $f.properties.audiences.Count -ne 1 -or
   $f.properties.audiences[0] -cne 'api://AzureADTokenExchange'){throw 'binding'}
 $a=Invoke-LabArm GET "$scope/providers/Microsoft.Authorization/roleAssignments/$(New-TrgGuid "$scope/$principal/$rw")" 2022-04-01
 if($a.properties.scope -ine $scope -or $a.properties.principalId -ine $principal -or $a.properties.roleDefinitionId.Split('/')[-1] -ine $rw.Split('/')[-1]){throw 'scope'}
 $receipts+=@{copy=$letter;access='add,read';scope='container';private=$true;subject=$subject;federated=$true}
}
@{observed=[datetime]::UtcNow.ToString('o');copies=$receipts;inherited_review='unchanged';retention_added=$false;state='operational-only'}|ConvertTo-Json -Compress -Depth 5
