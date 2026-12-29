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
$bh=@{Authorization='Bearer '+(az account get-access-token --subscription $subid --resource https://storage.azure.com/ --query accessToken -o tsv --only-show-errors);'x-ms-version'='2023-11-03'}
function Send-TrgSource([byte[]]$data){
 $hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data)).ToLowerInvariant()
 $url="https://$($twin[0]).blob.core.windows.net/source/sha256/$hash"
 $headers=$bh+@{'x-ms-date'=[DateTime]::UtcNow.ToString('R');'If-None-Match'='*';'x-ms-blob-type'='BlockBlob'}
 $w=Invoke-WebRequest -Method PUT -Uri $url -Body $data -ContentType 'application/octet-stream' -Headers $headers -MaximumRedirection 0 -SkipHttpErrorCheck
 if($w.StatusCode -notin @(201,412,409)){throw "source upload $($w.StatusCode), $($w.Headers['x-ms-error-code'])"}
 $x=Invoke-WebRequest -Method GET -Uri $url -Headers ($bh+@{'x-ms-date'=[DateTime]::UtcNow.ToString('R')}) -MaximumRedirection 0
 if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$x.Content)).ToLowerInvariant() -ne $hash){throw 'source verification'}
 return $hash
}
function Send-TrgInputs($files) {
 $hashes=[ordered]@{}
 foreach($path in $files){
   if($path -notmatch '^[a-z0-9]+(/[A-Za-z0-9_][A-Za-z0-9_.-]*)+$'){throw 'unsafe path'}
   $hashes[$path]=Send-TrgSource ([IO.File]::ReadAllBytes("$src/$path"))
 }
 Send-TrgSource ([Text.Encoding]::UTF8.GetBytes(($hashes | ConvertTo-Json -Compress)))
}
