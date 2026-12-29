$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$azsub=az account show --only-show-errors |ConvertFrom-Json
if($azsub.name -cne 'FHIR' -or $azsub.state -ne 'Enabled' -or $azsub.environmentName -ne 'AzureCloud'){throw "Contexte FHIR absent"}
$subid=$azsub.id
$hdr=@{Authorization='Bearer '+(az account get-access-token --subscription $subid --resource https://management.azure.com --query accessToken -o tsv --only-show-errors)}
$region='francecentral'
$campaign='trg31aks-19d3b7b-261229'
$rgname="rg-$campaign"
$root="/subscriptions/$subid/resourceGroups/$rgname"
$twin=@('trg31apr19d3b7b261229','trg31bpr19d3b7b261229')
$aks='aks-trg31-19d3b7b'
$acr='trg31img19d3b7b261229'
$tags=@{owner="trg31-research";campaign=$campaign;purpose="isolated-lab";limitEUR="30";evidenceDays="30";expiry="2027-01-05T22:00:00Z"}
function Invoke-LabArm([string]$method,[string]$path,[string]$version,[object]$body=$null){
 if($method -ne 'GET' -and $path -cne $root -and !$path.StartsWith("$root/providers/",[System.StringComparison]::Ordinal)){throw 'Portée interdite'}
 if($path.Contains('..') -or $path -match '[?%#\\]'){throw 'Chemin interdit'}
 $arg=@{Uri="https://management.azure.com$($path)?api-version=$version";Method=$method;Headers=$hdr;TimeoutSec=110;MaximumRedirection=0}
 if ($null -ne $body){ $arg.Body=($body|ConvertTo-Json -Depth 90 -Compress); $arg.ContentType='application/json' }
 try{Invoke-RestMethod @arg}catch{ $err=$_.ErrorDetails.Message; if($err){$err=$err.Replace($subid,'SUB') -replace '[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}','ID';throw $err.Substring(0,[Math]::Min($err.Length,570))};throw "ARM $method $($_.Exception.Response.StatusCode)" }
}
function Assert-LabGroup {
 $g=Invoke-LabArm GET $root 2022-09-01
 if($g.tags.owner -cne $tags.owner -or $g.tags.campaign -cne $campaign -or $g.location -cne $region -or $g.tags.limitEUR -cne '30'){throw 'Ownership'}
}

# Preparation only. No cluster or compute. Refuse a different existing group.
if ((az group exists --name $rgname --subscription $subid --only-show-errors) -eq "false") {
 $g=Invoke-LabArm PUT $root 2022-09-01 @{location=$region;tags=$tags}
}
Assert-LabGroup
$initial=(Invoke-LabArm GET "$root/resources" 2021-04-01).value
foreach($account in $twin){
 $path="$root/providers/Microsoft.Storage/storageAccounts/$account"
 if ($initial.id -contains $path){
    $s=Invoke-LabArm GET $path 2023-05-01
    if($s.tags.campaign -cne $campaign -or $s.properties.allowSharedKeyAccess -ne $false -or $s.properties.allowBlobPublicAccess -ne $false -or $s.properties.minimumTlsVersion -ne 'TLS1_2' -or $s.kind -ne 'StorageV2'){throw 'compte divergent'}
 } else {
    $s=Invoke-LabArm PUT $path 2023-05-01 @{kind='StorageV2';location=$region;sku=@{name='Standard_LRS'};tags=$tags;properties=@{accessTier='Hot';allowBlobPublicAccess=$false;allowCrossTenantReplication=$false;allowSharedKeyAccess=$false;supportsHttpsTrafficOnly=$true;minimumTlsVersion='TLS1_2';defaultToOAuthAuthentication=$true}}
 }
 'GPv2 demandée'
}
$mpath="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-test"
$u=Invoke-LabArm PUT $mpath 2023-01-31 @{location=$region;tags=$tags}
'MI '+[bool]$u.properties.principalId
foreach($account in $twin){
 $path="$root/providers/Microsoft.Storage/storageAccounts/$account"
 for($i=0;$i -lt 25;$i++){$s=Invoke-LabArm GET $path 2023-05-01; if($s.properties.provisioningState -eq 'Succeeded'){break}; Start-Sleep -Seconds 4}
 if($s.properties.provisioningState -ne 'Succeeded'){throw 'GPv2 pending'}
 $containers=@('evidence')
 if($account -eq $twin[0]){$containers+=@('state','source')}
 foreach($cont in $containers){
  $p="$path/blobServices/default/containers/$cont"
  $b=Invoke-LabArm PUT $p 2023-05-01 @{properties=@{publicAccess='None'}}
  if($cont -eq 'evidence'){
    $ip="$p/immutabilityPolicies/default"
    if($b.properties.hasImmutabilityPolicy){$imm=Invoke-LabArm GET $ip 2023-05-01}
    else{$imm=Invoke-LabArm PUT $ip 2023-05-01 @{properties=@{immutabilityPeriodSinceCreationInDays=30;allowProtectedAppendWrites=$false}}}
    if($imm.properties.immutabilityPeriodSinceCreationInDays -ne 30){throw 'Retention'}
    "WORM "+$imm.properties.state
  }
  "$cont "+$b.properties.publicAccess
 }
}

Assert-LabGroup
function New-TrgGuid([string]$key){return [guid]::new([byte[]][Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($key))[0..15]).ToString()}
function New-TrgRole([string]$name,$actions,$dataActions){
 $guid=New-TrgGuid "$root/$name"
 $p="$root/providers/Microsoft.Authorization/roleDefinitions/$guid"
 $wanted=@{properties=@{roleName="$campaign-$name";description="TRG only $name";type="CustomRole";permissions=@(@{actions=@($actions);notActions=@();dataActions=@($dataActions);notDataActions=@()});assignableScopes=@($root)}}
 $r=Invoke-LabArm PUT $p 2022-04-01 $wanted
 return $r.id
}
function Grant-TrgRole([string]$scope,[string]$principal,[string]$role,[string]$type){
 $guid=New-TrgGuid "$scope/$principal/$role"
 $p="$scope/providers/Microsoft.Authorization/roleAssignments/$guid"
 $a=Invoke-LabArm PUT $p 2022-04-01 @{properties=@{roleDefinitionId=$role;principalId=$principal;principalType=$type}}
 if($a.properties.principalId -ne $principal){throw 'RBAC'}
}
$blobop='Microsoft.Storage/storageAccounts/blobServices/containers/blobs'
$reader="/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
$uscope="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-test"
$u=Invoke-LabArm GET $uscope 2023-01-31
$me=az ad signed-in-user show --only-show-errors --query id -o tsv
$rw=New-TrgRole 'append-verify' @() @("$blobop/read","$blobop/write")
'role_OK'
foreach($account in $twin){
 $base="$root/providers/Microsoft.Storage/storageAccounts/$account/blobServices/default/containers"
 Grant-TrgRole "$base/evidence" $u.properties.principalId $rw ServicePrincipal
 Grant-TrgRole "$base/evidence" $me $reader User
 if($account -eq $twin[0]){
  Grant-TrgRole "$base/state" $u.properties.principalId $rw ServicePrincipal
  Grant-TrgRole "$base/source" $u.properties.principalId $reader ServicePrincipal
  Grant-TrgRole "$base/source" $me $rw User
  Grant-TrgRole "$base/state" $me $reader User
 }
 "RBAC OK"
}
