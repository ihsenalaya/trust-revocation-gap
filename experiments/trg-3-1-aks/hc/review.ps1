param([ValidateSet("Run","Read")][string]$Action="Read")
$Batch="trg-hc-review-v1"
. "$PSScriptRoot/../infra/control.ps1"
. "$PSScriptRoot/../control/review/region.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-archive-19d3b7b"
$ver='2024-10-23'
$a=Invoke-LabArm GET $acct $ver
if ($a.tags.campaign -cne $campaign -or $a.tags.owner -cne $tags.owner -or $a.location -cne $region -or !$a.identity.principalId -or !$a.properties.disableLocalAuth -or $a.properties.publicNetworkAccess -ne $false){throw 'identity or configuration'}
$rb="$acct/runbooks/$Batch"
$job="$acct/jobs/$(New-TrgGuid "$campaign/$Batch")"
if($Action -eq 'Read'){
 $j=Invoke-LabArm GET $job $ver
 $r=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$job/output?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
 $raw=if ($r.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($r.Content)}else{[string]$r.Content}
 $lines=@($raw -split "\n"|Where-Object {$_ -match '^(?:Q1REVIEW|Q1ERROR|HC_SUMMARY) ' -and $_ -notmatch 'https?://|/subscriptions|authorization|token|Bearer '}|ForEach-Object {
     if($_ -match '^(?:Q1REVIEW|HC_SUMMARY) (\{.*\})\s*$'){$Matches[1]|ConvertFrom-Json}
     if($_ -match '^Q1ERROR (\d+) (\S+) ([A-Za-z]+) ([0-9]+)\s*$'){@{rank=$Matches[1];error=$Matches[2];type=$Matches[3];code=$Matches[4]}}
 })
 @{status=$j.properties.status;end=$j.properties.endTime;output=$lines}|ConvertTo-Json -Compress -Depth 10
 return
}
$old=Invoke-LabArm GET "$acct/runbooks" $ver
if ($old.nextLink -or $old.value.name -contains $Batch){throw 'duplicate name'}

$read="/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
foreach($base in $twin){
 $scope="$root/providers/Microsoft.Storage/storageAccounts/$base/blobServices/default/containers/trg-qualification-01"
 $c=Invoke-LabArm GET $scope 2023-05-01
 if($c.properties.metadata.purpose -ne 'trgq1' -or $c.properties.publicAccess -ne 'None'){throw 'isolation'}
 $acl=Invoke-LabArm GET "$scope/providers/Microsoft.Authorization/roleAssignments" 2022-04-01
 if($acl.nextLink){throw 'partial list'}
 if(!@($acl.value|Where-Object {$_.properties.principalId -eq $a.identity.principalId -and $_.properties.roleDefinitionId -ieq $read -and $_.properties.scope -ieq $scope}).Count){
  throw 'missing reader'
 }
}
$helper=[IO.File]::ReadAllText("$PSScriptRoot/independent.py").Replace('__LAB_STORES__',($twin|ConvertTo-Json -Compress))
$spec=Get-Content -Raw "$PSScriptRoot/images.json"|ConvertFrom-Json
if($spec.pilot.revision -cnotmatch '^[a-f0-9]{40}$' -or $spec.pins.operator_sha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'pins'}
$guard=Invoke-LabArm GET "$root/providers/Microsoft.Logic/workflows/trg31-hc-guard" 2019-05-01
if ($guard.tags.campaign -cne $campaign -or $guard.tags.qualification -cne 'hc' -or $guard.properties.parameters.seed.value -cne $spec.previous){throw 'guard lineage'}
$until=([datetime]$guard.properties.parameters.limit.value).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$source=$helper.Replace('__HC_REVISION__',$spec.pilot.revision).Replace('__HC_PINS__',($spec.pins|ConvertTo-Json -Compress -Depth 10)).Replace('__HC_FIRST__',[string]$spec.first).Replace('__HC_LAST__',[string]$spec.last).Replace('__HC_PREVIOUS_SHA256__',$spec.previous).Replace('__HC_UNTIL__',$until)
if($source -match '__HC_'){throw 'missing pin'}
$def=@{location=$region;tags=@{owner=$tags.owner;campaign=$campaign;qualification="q1";expiry=$tags.expiry};properties=@{runbookType='Python';runtimeEnvironment='Python-3.10';description='P5 HC independent read-only signed evidence analysis';logVerbose=$false;logProgress=$false;draft=@{inEdit=$true}}}
$created=Invoke-LabArm PUT $rb $ver $def
if($created.tags.campaign -cne $campaign){throw 'code ownership'}
$uri="https://management.azure.com$rb/draft/content?api-version=$ver"
$bytes=[Text.Encoding]::UTF8.GetBytes($source)
$w=Invoke-WebRequest -Method PUT -Headers $hdr -Uri $uri -Body $bytes -ContentType 'text/plain; charset=utf-8' -MaximumRedirection 0 -SkipHttpErrorCheck
if ($w.StatusCode -notin @(200,201,202)){throw "draft $($w.StatusCode)"}
for($i=0;$i -lt 12;$i++){
 $get=Invoke-WebRequest -Method GET -Headers $hdr -Uri $uri -MaximumRedirection 0 -SkipHttpErrorCheck
 $str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
 if ($get.StatusCode -eq 200 -and $str.Trim([char]0xfeff).Replace("`r","").Trim() -ceq $source.Trim()){break}
 Start-Sleep -Seconds 2
}
if ($i -eq 12){throw "draft mismatch $($get.StatusCode) $($str.Length) $($source.Length)"}
$null=Invoke-LabArm POST "$rb/publish" $ver
for($i=0;$i -lt 18;$i++){
 $pub=Invoke-LabArm GET $rb $ver
 if ($pub.properties.state -eq 'Published'){break}
 Start-Sleep -Seconds 2
}
if ($i -eq 18){throw 'publish timeout'}
$get=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
$str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
if ($get.StatusCode -ne 200 -or $str.Trim([char]0xfeff).Replace("`r","").Trim() -cne $source.Trim()){throw 'published content mismatch'}
$res=Invoke-LabArm PUT $job $ver @{properties=@{runbook=@{name=$Batch};parameters=@{}}}
@{status=$res.properties.status;reader=(Get-TrgHash $source);utc=[datetime]::UtcNow.ToString("o")}|ConvertTo-Json -Compress
